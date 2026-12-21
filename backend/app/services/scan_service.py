"""End-to-end repository scan orchestration service."""

from __future__ import annotations

import logging
import time
from collections import Counter
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.ai.reasoning_engine import generate_finding_explanation
from app.core.config import Settings, get_settings
from app.core.database import SessionLocal
from app.core.security import SecurityValidationError, redact_secrets
from app.engines.analyzers import get_all_adapters
from app.engines.ingestion import cleanup_ingested, ingest_github_repository, ingest_local_sample
from app.engines.normalizer import NormalizedFinding
from app.engines.risk_scorer import compute_overall_scan_risk
from app.core.display import coverage
from app.intelligence.origins import inspect_origins
from app.intelligence.context_extractor import enrich_findings_with_context
from app.intelligence.dependencies import extract_dependencies
from app.intelligence.language_detector import detect_languages
from app.intelligence.tree_builder import build_directory_tree
from app.ml.anomaly import detect_metric_anomalies
from app.ml.clustering import cluster_similar_findings, deduplicate_findings
from app.models.entities import Finding, Repository, Scan

logger = logging.getLogger(__name__)


def _update_progress(db: Session, scan: Scan, stage: str, percent: int, status: str | None = None) -> None:
    scan.progress_stage = stage
    scan.progress_percent = percent
    if status:
        scan.status = status
    db.commit()


def execute_scan_job(
    scan_id: str,
    *,
    sample_name: str | None = None,
    enable_ai: bool = False,
    selected_analyzers: list[str] | None = None,
    db_session: Session | None = None,
    settings: Settings | None = None,
) -> None:
    """Execute a complete repository scan safely.

    Designed for FastAPI BackgroundTasks in the MVP; can later be dropped
    verbatim into a Celery/RQ/Arq worker queue.
    """
    cfg = settings or get_settings()
    owns_session = db_session is None
    db = db_session or SessionLocal()
    ingested = None
    t_start = time.perf_counter()

    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            logger.error("Scan %s not found.", scan_id)
            return
        repo = db.get(Repository, scan.repository_id)
        if repo is None:
            scan.status = "failed"
            scan.error_message = "Associated repository record not found."
            db.commit()
            return

        scan.started_at = datetime.now(UTC)
        _update_progress(db, scan, "Downloading repository safely", 10, status="running")

        # 1. Repository Ingestion (isolated temp dir, no code execution)
        if sample_name:
            ingested = ingest_local_sample(sample_name, settings=cfg)
        elif repo.source_type == "sample" and repo.url.startswith("sample://"):
            ingested = ingest_local_sample(repo.url.removeprefix("sample://"), settings=cfg)
        else:
            ingested = ingest_github_repository(repo.url, branch=scan.branch, settings=cfg)

        scan.branch = ingested.branch
        scan.commit_sha = ingested.commit_sha
        scan.files_scanned = len(ingested.file_paths)
        scan.total_bytes = ingested.total_bytes

        # 2. Language detection, directory tree, dependency extraction
        _update_progress(db, scan, "Detecting languages & extracting repository structure", 25)
        detected_langs = detect_languages(ingested.root_dir, ingested.file_paths)
        dir_tree = build_directory_tree(ingested.file_paths, max_nodes=250)
        dependencies = extract_dependencies(ingested.root_dir, ingested.file_paths)

        scan.detected_languages = detected_langs
        repo.languages = detected_langs
        repo.default_branch = ingested.default_branch or ingested.branch
        db.commit()

        # 3. Tree-sitter syntax-aware intelligence
        _update_progress(db, scan, "Parsing source ASTs with Tree-sitter", 40)
        file_intel, ast_summary, app_metrics, origins, groups = inspect_origins(ingested.root_dir, ingested.file_paths)

        # 4. Run real static analysis adapters
        _update_progress(db, scan, "Running static security analyzers", 55)
        adapters = get_all_adapters()
        selected_set = {a.strip().lower() for a in selected_analyzers} if selected_analyzers else None
        raw_findings: list[NormalizedFinding] = []
        analyzer_statuses: list[dict[str, Any]] = []

        for adapter in adapters:
            if selected_set is not None and adapter.name.lower() not in selected_set:
                analyzer_statuses.append(
                    {
                        "name": adapter.name,
                        "display_name": adapter.display_name,
                        "target_languages": adapter.target_languages,
                        "status": "skipped",
                        "version": None,
                        "findings_count": 0,
                        "duration_seconds": 0.0,
                        "message": "Excluded by scan selection.",
                    }
                )
                continue

            # Guard overall scan deadline
            elapsed = time.perf_counter() - t_start
            if elapsed >= cfg.scan_total_timeout_seconds:
                analyzer_statuses.append(
                    {
                        "name": adapter.name,
                        "display_name": adapter.display_name,
                        "target_languages": adapter.target_languages,
                        "status": "timeout",
                        "version": None,
                        "findings_count": 0,
                        "duration_seconds": 0.0,
                        "message": "Skipped because overall scan timeout was reached.",
                    }
                )
                continue

            remaining = max(10, int(cfg.scan_total_timeout_seconds - elapsed))
            per_tool_timeout = min(cfg.analyzer_timeout_seconds, remaining)
            logger.info("Scan %s: running analyzer %s", scan_id, adapter.name)
            result = adapter.run(ingested.root_dir, detected_langs, timeout=per_tool_timeout)
            raw_findings.extend(result.findings)
            analyzer_statuses.append(result.to_status_dict())

        # 5. Context extraction (secret-safe)
        _update_progress(db, scan, "Correlating findings with source context", 72)
        enrich_findings_with_context(
            raw_findings,
            ingested.root_dir,
            file_intel,
            max_snippet_lines=cfg.max_snippet_lines,
        )

        # 6. Deduplication + TF-IDF cosine similarity clustering + experimental Isolation Forest
        _update_progress(db, scan, "Deduplicating & clustering findings", 82)
        deduped, removed_dups = deduplicate_findings(raw_findings)
        clusters = cluster_similar_findings(deduped, similarity_threshold=0.45)
        for item in deduped:
            origin = origins.get(item.file_path, {"kind": "unclassified", "reason": "No file match"})
            item.context_info = {**(item.context_info or {}), "origin": origin}
            if origin["kind"] in groups:
                groups[origin["kind"]]["findings"] += 1
        anomaly_report = detect_metric_anomalies(app_metrics, deduped)

        # 7. AI reasoning (auto-explain top N non-secret findings; secrets handled locally with zero LLM call)
        ai_explained_count = 0
        explanations_by_fp: dict[str, dict[str, Any]] = {}
        if enable_ai and deduped:
            _update_progress(db, scan, "Generating evidence-backed AI explanations", 90)
            limit = max(0, cfg.ai_max_auto_explain_findings)
            for idx, item in enumerate(deduped):
                if idx >= limit and not item.is_secret:
                    break
                payload = {
                    "analyzer": item.analyzer,
                    "rule_id": item.rule_id,
                    "title": item.title,
                    "description": item.description,
                    "severity": item.severity,
                    "confidence": item.confidence,
                    "file_path": item.file_path,
                    "start_line": item.start_line,
                    "end_line": item.end_line,
                    "cwe_id": item.cwe_id,
                    "evidence": item.evidence,
                    "code_snippet": item.code_snippet,
                    "context_info": item.context_info,
                    "remediation": item.remediation,
                    "is_secret": item.is_secret,
                }
                if idx < limit:
                    explanations_by_fp[item.fingerprint] = generate_finding_explanation(
                        payload, settings=cfg
                    ).model_dump()
                    ai_explained_count += int(explanations_by_fp[item.fingerprint]["is_ai_generated"])

        # 8. Aggregate heuristic scan risk
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for item in deduped:
            sev_counts[item.severity] = sev_counts.get(item.severity, 0) + 1
        overall_score, overall_sev = compute_overall_scan_risk([f.risk_score for f in deduped])

        # Persist findings
        db.query(Finding).filter(Finding.scan_id == scan.id).delete()
        for item in deduped:
            db.add(
                Finding(
                    scan_id=scan.id,
                    fingerprint=item.fingerprint,
                    rule_id=item.rule_id,
                    title=item.title,
                    description=item.description,
                    category=item.category,
                    severity=item.severity,
                    confidence=item.confidence,
                    file_path=item.file_path,
                    start_line=item.start_line,
                    end_line=item.end_line,
                    analyzer=item.analyzer,
                    cwe_id=item.cwe_id,
                    owasp_category=item.owasp_category,
                    evidence=item.evidence,
                    code_snippet=item.code_snippet,
                    context_info=item.context_info,
                    is_secret=item.is_secret,
                    risk_score=item.risk_score,
                    risk_factors=item.risk_factors,
                    cluster_id=item.cluster_id,
                    duplicate_count=item.duplicate_count,
                    merged_analyzers=item.merged_analyzers,
                    ai_explanation=explanations_by_fp.get(item.fingerprint),
                    remediation=item.remediation,
                    source_type="static_analyzer",
                )
            )

        any_completed = any(s["status"] in {"completed", "partial"} for s in analyzer_statuses)
        scan.status = "completed" if any_completed else "failed"
        if any_completed:
            scan.progress_stage = "Completed with partial coverage" if coverage(analyzer_statuses)["state"] == "partial" else "Completed"
        elif analyzer_statuses and not coverage(analyzer_statuses)["applicable"]:
            scan.progress_stage = "No applicable checks"
            scan.error_message = "No selected tool matched these files. Review languages and dependency manifests."
        else:
            scan.progress_stage = "No analyzer completed"
            scan.error_message = "No analyzer completed. Check tool availability and errors below."
        scan.progress_percent = 100
        scan.completed_at = datetime.now(UTC)
        scan.duration_seconds = round(time.perf_counter() - t_start, 3)
        scan.overall_risk_score = overall_score
        scan.overall_severity = overall_sev
        scan.total_findings = len(deduped)
        scan.severity_counts = sev_counts
        scan.analyzer_statuses = analyzer_statuses
        scan.intelligence_summary = {
            "directory_tree": dir_tree,
            "dependencies": dependencies,
            "ast_summary": ast_summary,
            "source_groups": groups,
            "file_origins": origins,
            "skipped_files": ingested.skipped_files,
            "skipped_reasons": ingested.skipped_reasons,
            "analyzer_counts": dict(Counter(f.analyzer for f in deduped)),
        }
        scan.ml_summary = {
            "deduplication": {
                "method": "fingerprint + (file, line, cwe/topic) merge",
                "raw_findings_count": len(raw_findings),
                "unique_findings_count": len(deduped),
                "duplicates_removed": removed_dups,
            },
            "clustering": {
                "method": "sklearn TfidfVectorizer + cosine_similarity",
                "similarity_threshold": 0.45,
                "cluster_count": len(clusters),
                "clusters": clusters[:40],
            },
            "anomaly_detection": anomaly_report,
            "ai_explanations_generated": ai_explained_count,
            "local_explanations_generated": len(explanations_by_fp) - ai_explained_count,
            "ai_provider_effective": cfg.effective_ai_provider,
            "future_interfaces": [
                {"name": "FalsePositiveClassifier", "status": "interface_only_not_trained"},
                {"name": "FeedbackRiskPrioritizer", "status": "interface_only_not_trained"},
                {"name": "LearningToRankModel", "status": "interface_only_not_trained"},
            ],
        }
        repo.last_scan_at = scan.completed_at
        db.commit()
        logger.info(
            "Scan %s completed in %.2fs (%d unique findings, %d removed duplicates)",
            scan_id,
            scan.duration_seconds,
            len(deduped),
            removed_dups,
        )

    except httpx.TimeoutException:
        _mark_failed(db, scan_id, "GitHub request timed out. Check connectivity and try again.", t_start)
    except httpx.RequestError:
        _mark_failed(db, scan_id, "GitHub could not be reached. Check network and proxy settings.", t_start)
    except SecurityValidationError as exc:
        logger.warning("Scan %s rejected by security policy: %s", scan_id, exc)
        _mark_failed(db, scan_id, str(exc), t_start)
    except Exception as exc:
        logger.error("Scan %s failed (%s)", scan_id, type(exc).__name__)
        _mark_failed(db, scan_id, "Unexpected processing error. Check the backend log.", t_start)
    finally:
        # Mandatory security requirement: ALWAYS delete temporary repository files
        cleanup_ingested(ingested)
        if owns_session:
            db.close()


def _mark_failed(db: Session, scan_id: str, message: str, t_start: float) -> None:
    try:
        db.rollback()
        scan = db.get(Scan, scan_id)
        if scan:
            scan.status = "failed"
            scan.progress_stage = "Failed"
            scan.error_message = redact_secrets(message)[:500]
            scan.completed_at = datetime.now(UTC)
            scan.duration_seconds = round(time.perf_counter() - t_start, 3)
            db.commit()
    except Exception:
        logger.exception("Failed to record failure status for scan %s", scan_id)

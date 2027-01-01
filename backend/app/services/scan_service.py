"""End-to-end repository scan orchestration service."""

from __future__ import annotations

import logging
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Event
from typing import Any

import httpx
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.ai.reasoning_engine import generate_finding_explanation
from app.core.config import Settings, get_settings
from app.core.database import SessionLocal
from app.core.display import coverage
from app.core.limits import last_isolation, scan_workspace, tool_scope
from app.core.security import SecurityValidationError, redact_secrets
from app.engines.analyzers import get_all_adapters
from app.engines.analyzers.base import AnalyzerResult
from app.engines.ingestion import (
    cleanup_ingested,
    ingest_github_repository,
    ingest_local_sample,
)
from app.engines.normalizer import NormalizedFinding
from app.engines.risk_scorer import compute_overall_scan_risk
from app.intelligence.context_extractor import enrich_findings_with_context
from app.intelligence.dependencies import extract_dependencies
from app.intelligence.language_detector import detect_languages
from app.intelligence.origins import inspect_origins
from app.intelligence.tree_builder import build_directory_tree
from app.ml.anomaly import detect_metric_anomalies
from app.ml.clustering import cluster_similar_findings, deduplicate_findings
from app.models.entities import Finding, Repository, Scan
from app.services import local_jobs
from app.services.analyzer_slots import scheduled
from app.services.incremental import Plan

logger = logging.getLogger(__name__)


def _update_progress(
    db: Session, scan: Scan, stage: str, percent: int, status: str | None = None
) -> None:
    scan.progress_stage = stage
    scan.progress_percent = percent
    if status:
        scan.status = status
    local_jobs.commit(db)


def execute_scan_job(
    scan_id: str,
    *,
    sample_name: str | None = None,
    enable_ai: bool = False,
    selected_analyzers: list[str] | None = None,
    installation_token: str | None = None,
    db_session: Session | None = None,
    settings: Settings | None = None,
) -> None:
    """Execute a complete repository scan safely.

    Local runs use the launcher. Production jobs run in one-shot containers.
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
            local_jobs.commit(db)
            return

        if cfg.app_env == "production" and repo.source_type == "zip":
            db.info["upload_job"] = scan.id
        scan.started_at = datetime.now(UTC)
        _update_progress(
            db,
            scan,
            "Extracting ZIP safely"
            if repo.source_type == "zip"
            else "Downloading repository safely",
            10,
            status="running",
        )

        # 1. Repository Ingestion (isolated temp dir, no code execution)
        if repo.source_type == "zip":
            from app.engines.uploads import ingest

            ingested = ingest(
                scan.job_options["archive_key"], cfg, repo.url.removeprefix("zip://")
            )
        elif sample_name:
            ingested = ingest_local_sample(sample_name, settings=cfg)
        elif repo.source_type == "sample" and repo.url.startswith("sample://"):
            ingested = ingest_local_sample(
                repo.url.removeprefix("sample://"), settings=cfg
            )
        else:
            if installation_token:
                scoped = cfg.model_copy(update={"github_token": installation_token})
                ingested = ingest_github_repository(
                    repo.url, branch=scan.branch, settings=scoped, installation=True
                )
                if ingested.commit_sha and not scan.branch.startswith(
                    ingested.commit_sha
                ):
                    raise SecurityValidationError("Archive commit mismatch.")
                ingested.commit_sha = scan.branch
            elif (scan.job_options or {}).get("public_pr"):
                ingested = ingest_github_repository(
                    repo.url,
                    settings=cfg.model_copy(update={"github_token": None}),
                    public_pr=scan.job_options["public_pr"],
                    prioritize_headers=scan.job_options.get("profile") == "quantum",
                )
            else:
                ingested = ingest_github_repository(
                    repo.url,
                    branch=scan.branch,
                    settings=cfg,
                    **(
                        {"prioritize_headers": True}
                        if (scan.job_options or {}).get("profile") == "quantum"
                        else {}
                    ),
                )

        scan.branch = ingested.branch
        scan.commit_sha = ingested.commit_sha
        scan.files_scanned = len(ingested.file_paths)
        scan.total_bytes = ingested.total_bytes

        # 2. Language detection, directory tree, dependency extraction
        _update_progress(
            db, scan, "Detecting languages & extracting repository structure", 25
        )
        measurements = ingested.measurements
        detected_langs = detect_languages(
            ingested.root_dir, ingested.file_paths, measurements
        )
        dir_tree = build_directory_tree(ingested.file_paths, max_nodes=250)
        dependencies = extract_dependencies(ingested.root_dir, ingested.file_paths)

        profile = (scan.job_options or {}).get("profile", "standard")
        quantum = None
        scan.detected_languages = detected_langs
        if profile in {"quantum", "comprehensive"}:
            from app.quantum.engine import analyze, persist

            _update_progress(db, scan, "Inventorying cryptographic assets", 35)
            cancel = db.info["lease"][2] if "lease" in db.info else Event()
            end = time.monotonic() + min(
                cfg.analyzer_timeout_seconds,
                cfg.scan_total_timeout_seconds - (time.perf_counter() - t_start),
            )
            quantum = analyze(db, scan, ingested, dependencies, cfg, cancel, end)
            if profile == "quantum":
                persist(db, scan, quantum)
                summary = quantum[0]
                scan.intelligence_summary = {
                    "quantum": summary,
                    "skipped_files": ingested.skipped_files,
                }
                scan.status = "completed"
                scan.progress_stage = (
                    "Inventory complete"
                    if not summary["limited"]
                    else "Inventory complete with gaps"
                )
                scan.progress_percent = 100
                scan.completed_at = datetime.now(UTC)
                scan.duration_seconds = round(time.perf_counter() - t_start, 3)
                local_jobs.commit(db)
                return

        repo.languages = detected_langs
        repo.default_branch = ingested.default_branch or ingested.branch
        local_jobs.commit(db)

        # 3. Tree-sitter syntax-aware intelligence
        _update_progress(db, scan, "Parsing source ASTs with Tree-sitter", 40)
        file_intel, ast_summary, app_metrics, origins, groups = inspect_origins(
            ingested.root_dir,
            ingested.file_paths,
            cfg.max_parsed_files,
            cfg.app_env != "production",
            measurements,
            ingested.source_types,
        )

        # 4. Run real static analysis adapters
        _update_progress(db, scan, "Running static security analyzers", 55)
        adapters = get_all_adapters()
        selected_set = (
            {a.strip().lower() for a in selected_analyzers}
            if selected_analyzers
            else None
        )
        raw_findings: list[NormalizedFinding] = []
        analyzer_statuses: list[dict[str, Any]] = []

        deadline = (
            time.monotonic()
            + cfg.scan_total_timeout_seconds
            - (time.perf_counter() - t_start)
        )

        plan = Plan(db, scan, ingested, cfg, selected_set)
        results = []

        stop = db.info["lease"][2] if "lease" in db.info else Event()

        workdir = scan_workspace.get()

        def run_adapter(adapter):
            def status(state, message):
                return AnalyzerResult(
                    adapter.name,
                    adapter.display_name,
                    adapter.target_languages,
                    state,
                    message=message,
                )

            if selected_set is not None and adapter.name.lower() not in selected_set:
                return status("skipped", "Excluded by scan selection.")
            if cfg.app_env == "production":
                if repo.source_type == "zip":
                    from sqlalchemy import select

                    with SessionLocal() as reader:
                        if (
                            reader.scalar(select(Scan.status).where(Scan.id == scan_id))
                            != "running"
                        ):
                            return status("skipped", "Upload cancelled.")
                return execute(adapter, status)
            return scheduled(
                adapter.name,
                stop,
                deadline,
                submitted,
                lambda: execute(adapter, status),
                lambda cancelled: (
                    status("failed", "Scan cancelled in analyzer queue.")
                    if cancelled
                    else status(
                        "timeout", "Overall scan deadline reached in analyzer queue."
                    )
                ),
            )

        def execute(adapter, status):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return status("timeout", "Overall scan deadline reached.")
            location = scan_workspace.set(workdir)
            limits = tool_scope.set(
                (cfg, stop) if cfg.app_env != "production" else None
            )
            iso_token = last_isolation.set("")
            try:
                from app.services.analyzer_slots import run_with_budget

                result = run_with_budget(
                    adapter,
                    lambda budget: plan.run(adapter, detected_langs, timeout=budget),
                    stop,
                    deadline,
                    cfg.analyzer_timeout_seconds,
                    cfg.app_env != "production" and not cfg.sandbox_image,
                )
                iso = last_isolation.get()
                if iso and "isolation" not in result.diagnostics:
                    result.diagnostics = {**result.diagnostics, "isolation": iso}
                return result
            except TimeoutError:
                return status("timeout", "Scan deadline reached before execution.")
            except (
                SQLAlchemyError,
                OSError,
                RuntimeError,
                ValueError,
                TypeError,
                LookupError,
                ArithmeticError,
                AttributeError,
                ImportError,
                AssertionError,
                MemoryError,
                httpx.HTTPError,
            ) as exc:
                logger.warning(
                    "Adapter %s failed (%s)", adapter.name, type(exc).__name__
                )
                return status(
                    "failed", "Analyzer failed while processing this snapshot."
                )
            finally:
                last_isolation.reset(iso_token)
                tool_scope.reset(limits)
                scan_workspace.reset(location)

        workers = cfg.analyzer_concurrency if cfg.app_env != "production" else 1
        submitted = time.monotonic()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for result in pool.map(run_adapter, adapters):
                results.append(result)
                raw_findings.extend(result.findings)
                analyzer_statuses.append(result.to_status_dict())

        graph = dependencies["graph"]
        if ingested.skipped_files:
            graph["coverage"] = "partial"
            graph["issues"]["Files excluded during ingestion"] = ingested.skipped_files
        if cfg.app_env != "production" and (
            (scan.job_options or {}).get("check_lock_advisories") or cfg.lock_advisories
        ):
            if cfg.sandbox_image:
                graph["advisories"] = "Disabled by offline sandbox"
            else:
                from app.intelligence.advisories import audit

                def reject_audit(cancelled):
                    message = (
                        "Cancelled in advisory queue."
                        if cancelled
                        else "Advisory queue deadline reached."
                    )
                    graph["advisories"] = message
                    return AnalyzerResult(
                        "osv", "OSV lockfile advisories", [], "failed", message=message
                    )

                report = scheduled(
                    "osv",
                    stop,
                    deadline,
                    time.monotonic(),
                    lambda: audit(graph, deadline, stop),
                    reject_audit,
                )
                raw_findings.extend(report.findings)
                analyzer_statuses.append(report.to_status_dict())

        # 5. Context extraction (secret-safe)
        _update_progress(db, scan, "Correlating findings with source context", 72)
        enrich_findings_with_context(
            raw_findings,
            ingested.root_dir,
            file_intel,
            max_snippet_lines=cfg.max_snippet_lines,
        )

        plan.capture(zip(adapters, results, strict=True))
        # 6. Deduplication + TF-IDF cosine similarity clustering + experimental Isolation Forest
        _update_progress(db, scan, "Deduplicating & clustering findings", 82)
        deduped, removed_dups = deduplicate_findings(raw_findings)
        clusters = cluster_similar_findings(deduped, similarity_threshold=0.45)
        for item in deduped:
            origin = origins.get(
                item.file_path, {"kind": "unclassified", "reason": "No file match"}
            )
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
                if idx >= limit or time.monotonic() >= deadline:
                    break
                payload = {
                    "category": item.category,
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
                    ai_explained_count += int(
                        explanations_by_fp[item.fingerprint]["is_ai_generated"]
                    )

        # 8. Aggregate heuristic scan risk
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for item in deduped:
            sev_counts[item.severity] = sev_counts.get(item.severity, 0) + 1
        overall_score, overall_sev = compute_overall_scan_risk(
            [f.risk_score for f in deduped]
        )

        from app.engines.exposure import exposure

        exposure_summary = exposure(
            deduped, ingested.root_dir, getattr(ingested, "canonical_url", "")
        )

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

        any_completed = any(
            s["status"] in {"completed", "partial"} for s in analyzer_statuses
        )
        scan.status = (
            "failed"
            if not any_completed
            else (
                "partial"
                if coverage(analyzer_statuses)["state"] == "partial"
                else "completed"
            )
        )
        if any_completed:
            scan.progress_stage = (
                "Completed with partial coverage"
                if coverage(analyzer_statuses)["state"] == "partial"
                else "Completed"
            )
        elif analyzer_statuses and not coverage(analyzer_statuses)["applicable"]:
            scan.progress_stage = "No applicable checks"
            scan.error_message = "No selected tool matched these files. Review languages and dependency manifests."
        else:
            scan.progress_stage = "No analyzer completed"
            scan.error_message = (
                "No analyzer completed. Check tool availability and errors below."
            )
        scan.progress_percent = 100
        scan.completed_at = datetime.now(UTC)
        scan.duration_seconds = round(time.perf_counter() - t_start, 3)
        scan.overall_risk_score = overall_score
        scan.overall_severity = overall_sev
        scan.total_findings = len(deduped)
        scan.severity_counts = sev_counts
        scan.analyzer_statuses = analyzer_statuses
        scan.intelligence_summary = {
            "exposure": exposure_summary,
            "directory_tree": dir_tree,
            "incremental": plan.summary,
            "syntax_budget": cfg.max_parsed_files,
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
            "local_explanations_generated": len(explanations_by_fp)
            - ai_explained_count,
            "ai_provider_effective": cfg.effective_ai_provider,
        }
        if quantum and scan.status in {"completed", "partial"}:
            persist(db, scan, quantum)
            scan.intelligence_summary = {
                **scan.intelligence_summary,
                "quantum": quantum[0],
            }
        plan.persist(db, scan)
        repo.last_scan_at = scan.completed_at
        local_jobs.commit(db)
        logger.info(
            "Scan %s %s in %.2fs (%d unique findings, %d removed duplicates)",
            scan_id,
            scan.status,
            scan.duration_seconds,
            len(deduped),
            removed_dups,
        )

    except local_jobs.LostClaim:
        db.rollback()
    except TimeoutError:
        _mark_failed(db, scan_id, "Inventory execution budget exceeded.", t_start)
    except httpx.TimeoutException:
        _mark_failed(
            db,
            scan_id,
            "GitHub request timed out. Check connectivity and try again.",
            t_start,
        )
    except httpx.RequestError:
        _mark_failed(
            db,
            scan_id,
            "GitHub could not be reached. Check network and proxy settings.",
            t_start,
        )
    except SecurityValidationError as exc:
        logger.warning("Scan %s rejected by security policy: %s", scan_id, exc)
        _mark_failed(db, scan_id, str(exc), t_start)
    except (
        SQLAlchemyError,
        OSError,
        RuntimeError,
        ValueError,
        TypeError,
        LookupError,
        ArithmeticError,
        AttributeError,
        ImportError,
        AssertionError,
        MemoryError,
        httpx.HTTPError,
    ) as exc:
        logger.error("Scan %s failed (%s)", scan_id, type(exc).__name__)
        _mark_failed(
            db, scan_id, "Unexpected processing error. Check the backend log.", t_start
        )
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
            if "lease" in db.info and message.startswith(
                ("GitHub request timed out", "GitHub could not be reached")
            ):
                if (
                    scan.status == "running"
                    and scan.job_options.get("_lease") == db.info["lease"][1]
                ):
                    local_jobs.retry(
                        db, scan_id, scan.job_options, time.time(), message
                    )
                    db.commit()
                return
            scan.status = "failed"
            scan.progress_stage = "Failed"
            scan.error_message = redact_secrets(message)[:500]
            scan.completed_at = datetime.now(UTC)
            scan.duration_seconds = round(time.perf_counter() - t_start, 3)
            local_jobs.commit(db)
    except Exception:
        logger.exception("Failed to record failure status for scan %s", scan_id)

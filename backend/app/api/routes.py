"""REST API endpoints for CodeGuard AI."""

from __future__ import annotations

import logging
from collections import Counter
from datetime import UTC, datetime, timedelta
from app.core.production import account, quota_lock
from typing import Annotated, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy import desc, func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.benchmark import latest as latest_benchmark
from app.ai.reasoning_engine import generate_finding_explanation
from app.core.display import coverage
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import SecurityValidationError, safe_resolve_child, validate_branch_name, validate_github_repo_url
from app.engines.analyzers import get_analyzer_availability
from functools import lru_cache
from app.models.entities import Finding, Repository, Scan
from app.schemas.api import (
    CreateRepoRequest,
    CreateScanRequest,
    DashboardSummaryResponse,
    FindingListResponse,
    FindingResponse,
    HealthResponse,
    RepositoryResponse,
    SampleRepoResponse,
    ScanDetailResponse,
    ScanSummaryResponse,
    SettingsStatusResponse,
)
from app.services.report_service import build_html_report, build_json_report
from app.services.scan_service import execute_scan_job

logger = logging.getLogger(__name__)
Db = Annotated[Session, Depends(get_db)]
router = APIRouter(prefix="/api")

_SAMPLE_DESCRIPTIONS: dict[str, tuple[str, list[str]]] = {
    "vuln-python-app": (
        "Intentionally vulnerable Flask/Python app with synthetic SQLi, command injection, pickle, YAML, weak hash, and secret patterns.",
        ["Python"],
    ),
    "vuln-node-app": (
        "Intentionally vulnerable Express/JavaScript app with synthetic eval, exec, XSS, path traversal, and TLS bypass patterns.",
        ["JavaScript"],
    ),
}


def _scan_to_summary(scan: Scan, repo: Repository) -> ScanSummaryResponse:
    return ScanSummaryResponse(
        id=scan.id,
        repository_id=repo.id,
        repository_name=repo.name,
        repository_owner=repo.owner,
        repository_url=repo.url,
        status=scan.status,
        progress_stage=scan.progress_stage,
        progress_percent=scan.progress_percent,
        branch=scan.branch,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        created_at=scan.created_at,
        duration_seconds=scan.duration_seconds,
        overall_risk_score=scan.overall_risk_score,
        overall_severity=scan.overall_severity,
        total_findings=scan.total_findings,
        files_scanned=scan.files_scanned,
        severity_counts=scan.severity_counts or {},
        detected_languages=scan.detected_languages or {},
        error_message=scan.error_message,
    )


def _repo_to_response(repo: Repository) -> RepositoryResponse:
    latest = repo.scans[0] if repo.scans else None
    return RepositoryResponse(
        id=repo.id,
        name=repo.name,
        owner=repo.owner,
        url=repo.url,
        default_branch=repo.default_branch,
        source_type=repo.source_type,
        languages=repo.languages or {},
        created_at=repo.created_at,
        last_scan_at=repo.last_scan_at,
        latest_scan_id=latest.id if latest else None,
        latest_scan_status=latest.status if latest else None,
        latest_risk_score=latest.overall_risk_score if latest else None,
        latest_total_findings=latest.total_findings if latest else None,
    )


@lru_cache(maxsize=1)
def _production_tools():
    # Installed CLI versions are fixed for the lifetime of this image.
    return get_analyzer_availability()


@router.get("/health", response_model=HealthResponse, tags=["System"])
def health_check(db: Db) -> HealthResponse:
    """Report API, database, AI provider, and analyzer availability."""
    cfg = get_settings()
    try:
        db.execute(text("SELECT 1"))
        db_status = f"ok ({cfg.database_dialect})"
        overall = "ok"
    except SQLAlchemyError as exc:
        logger.error("DB health check failed (%s)", type(exc).__name__)
        db_status = "error"
        overall = "degraded"

    analyzers = {} if cfg.app_env == "production" else {a["name"]: bool(a["available"]) for a in get_analyzer_availability()}
    return HealthResponse(
        status=overall,  # type: ignore[arg-type]
        database=db_status,
        ai_provider=cfg.effective_ai_provider,
        analyzers_available=analyzers,
    )


@router.get("/samples", response_model=list[SampleRepoResponse], tags=["Repositories"])
def list_samples() -> list[SampleRepoResponse]:
    """List allowlisted built-in intentionally vulnerable sample repositories (when enabled)."""
    cfg = get_settings()
    if not cfg.allow_local_samples or not cfg.samples_dir.is_dir():
        return []
    items: list[SampleRepoResponse] = []
    for entry in sorted(cfg.samples_dir.iterdir()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        desc_text, langs = _SAMPLE_DESCRIPTIONS.get(entry.name, ("Local sample repository", ["Unknown"]))
        file_count = sum(1 for p in entry.rglob("*") if p.is_file() and not p.name.startswith("."))
        items.append(SampleRepoResponse(name=entry.name, description=desc_text, languages=langs, file_count=file_count))
    return items


@router.post("/repos", response_model=RepositoryResponse, status_code=201, tags=["Repositories"])
def register_repository(payload: CreateRepoRequest, db: Db) -> RepositoryResponse:
    """Validate and register a public GitHub repository URL."""
    cfg = get_settings()
    try:
        parsed = validate_github_repo_url(payload.url, allowed_hosts=cfg.allowed_github_host_set)
        branch = validate_branch_name(payload.default_branch) or parsed.default_branch_hint
    except SecurityValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if cfg.app_env == "production":
        quota_lock(db)
    existing = db.scalar(select(Repository).where(Repository.account_id == account(), Repository.url == parsed.canonical_url))
    if existing is not None:
        return _repo_to_response(existing)

    repo = Repository(
            account_id=account(),
        name=parsed.name,
        owner=parsed.owner,
        url=parsed.canonical_url,
        default_branch=branch or "",
        source_type="github",
        languages={},
    )
    db.add(repo)
    db.commit()
    db.refresh(repo)
    return _repo_to_response(repo)


@router.get("/repositories", response_model=list[RepositoryResponse], tags=["Repositories"])
def list_repositories(db: Db) -> list[RepositoryResponse]:
    """List tracked repositories with their latest scan summary."""
    repos = list(db.scalars(select(Repository).where(Repository.account_id == account()).order_by(desc(Repository.created_at))).all())
    return [_repo_to_response(r) for r in repos]


@router.post("/scans", response_model=ScanSummaryResponse, status_code=202, tags=["Scans"])
def create_scan(
    payload: CreateScanRequest,
    background_tasks: BackgroundTasks,
    db: Db,
) -> ScanSummaryResponse:
    """Queue a background repository security scan (never blocks HTTP response)."""
    if sum(v is not None for v in (payload.url, payload.repository_id, payload.sample_name)) != 1:
        raise HTTPException(status_code=400, detail="Choose exactly one source.")
    if payload.selected_analyzers == []:
        raise HTTPException(status_code=400, detail="Select at least one tool.")
    cfg = get_settings()
    if cfg.app_env == "production":
        if payload.selected_analyzers:
            from app.engines.analyzers import get_all_adapters
            allowed = {adapter.name for adapter in get_all_adapters()}
            if len(payload.selected_analyzers) > len(allowed) or not set(payload.selected_analyzers) <= allowed:
                raise HTTPException(400, "Unknown or excessive analyzer selection.")
        quota_lock(db)
        identity = account()
        if not identity.startswith("github:"):
            raise HTTPException(401, "Sign in with GitHub.")
        own = Scan.repository.has(Repository.account_id == identity)
        active = Scan.status.in_(["queued", "running"])
        if db.scalar(select(func.count(Scan.id)).where(own, Scan.created_at >= datetime.now(UTC)-timedelta(days=1))) >= min(cfg.daily_scan_limit, 5):
            raise HTTPException(429, "Daily scan quota reached (5 scans per rolling 24 hours).")
        if db.scalar(select(func.count(Scan.id)).where(own, active)):
            raise HTTPException(429, "One active scan per account.")
        if db.scalar(select(func.count(Scan.id)).where(active)) >= cfg.global_queue_limit:
            raise HTTPException(503, "Scan queue full. Try later.")
    repo: Repository | None = None
    sample_name: str | None = None
    branch: str | None = None

    try:
        if payload.sample_name:
            if not cfg.allow_local_samples:
                raise HTTPException(status_code=403, detail="Local sample scanning is disabled.")
            clean_sample = payload.sample_name.strip()
            if not clean_sample or clean_sample.startswith(".") or "/" in clean_sample or chr(92) in clean_sample:
                raise HTTPException(status_code=400, detail="Invalid sample name.")
            sample_dir = safe_resolve_child(cfg.samples_dir, clean_sample)
            if not sample_dir.is_dir():
                raise HTTPException(status_code=404, detail=f"Sample repository '{clean_sample}' not found.")
            sample_name = clean_sample
            canonical = f"sample://{clean_sample}"
            repo = db.scalar(select(Repository).where(Repository.account_id == account(), Repository.url == canonical))
            if repo is None:
                repo = Repository(
                    account_id=account(),
                    name=clean_sample,
                    owner="codeguard-samples",
                    url=canonical,
                    default_branch="main",
                    source_type="sample",
                    languages={},
                )
                db.add(repo)
                db.flush()
            branch = "main"
        elif payload.repository_id:
            repo = db.get(Repository, payload.repository_id)
            if repo is None or repo.account_id != account():
                raise HTTPException(status_code=404, detail="Repository not found.")
            branch = validate_branch_name(payload.branch)
            if repo.source_type == "sample":
                if not cfg.allow_local_samples:
                    raise HTTPException(status_code=403, detail="Local samples are disabled.")
                branch = "main"
                sample_name = repo.url.removeprefix("sample://")
        elif payload.url:
            parsed = validate_github_repo_url(payload.url, allowed_hosts=cfg.allowed_github_host_set)
            branch = validate_branch_name(payload.branch) or parsed.default_branch_hint
            repo = db.scalar(select(Repository).where(Repository.account_id == account(), Repository.url == parsed.canonical_url))
            if repo is None:
                repo = Repository(
                    account_id=account(),
                    name=parsed.name,
                    owner=parsed.owner,
                    url=parsed.canonical_url,
                    default_branch=branch or "",
                    source_type="github",
                    languages={},
                )
                db.add(repo)
                db.flush()
        else:
            raise HTTPException(status_code=400, detail="Provide 'url', 'repository_id', or an allowlisted 'sample_name'.")
    except SecurityValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    scan = Scan(
        job_options={"sample_name": sample_name, "enable_ai": payload.enable_ai, "selected_analyzers": payload.selected_analyzers},
        repository_id=repo.id,
        status="queued",
        progress_stage="Queued for analysis",
        progress_percent=5,
        branch=branch,
        severity_counts={"critical": 0, "high": 0, "medium": 0, "low": 0},
        detected_languages={},
        analyzer_statuses=[],
        intelligence_summary={},
        ml_summary={},
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    if cfg.app_env == "production":
        return _scan_to_summary(scan, repo)
    background_tasks.add_task(
        execute_scan_job,
        scan.id,
        sample_name=sample_name,
        enable_ai=payload.enable_ai,
        selected_analyzers=payload.selected_analyzers,
    )
    return _scan_to_summary(scan, repo)


@router.get("/scans", response_model=list[ScanSummaryResponse], tags=["Scans"])
def list_scans(db: Db, limit: int = Query(default=25, ge=1, le=100)) -> list[ScanSummaryResponse]:
    """List recent repository scans."""
    scans = list(db.scalars(select(Scan).where(Scan.repository.has(Repository.account_id == account())).order_by(desc(Scan.created_at)).limit(limit)).all())
    return [_scan_to_summary(s, s.repository) for s in scans]


@router.get("/scans/{scan_id}", response_model=ScanDetailResponse, tags=["Scans"])
def get_scan(scan_id: str, db: Db) -> ScanDetailResponse:
    """Return detailed scan status, language distribution, analyzer statuses, intelligence, and ML summary."""
    scan = db.get(Scan, scan_id)
    if scan is None or scan.repository.account_id != account():
        raise HTTPException(status_code=404, detail="Scan not found.")
    repo = scan.repository
    summary = _scan_to_summary(scan, repo)
    return ScanDetailResponse(
        **summary.model_dump(),
        commit_sha=scan.commit_sha,
        total_bytes=scan.total_bytes,
        analyzer_statuses=scan.analyzer_statuses or [],
        intelligence_summary=scan.intelligence_summary or {},
        ml_summary=scan.ml_summary or {},
    )


@router.get("/findings/{scan_id}", response_model=FindingListResponse, tags=["Findings"])
def get_scan_findings(
    scan_id: str,
    db: Db,
    severity: str | None = Query(default=None),
    analyzer: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=200),
    cluster_id: int | None = Query(default=None),
) -> FindingListResponse:
    """Return normalized findings for a scan with optional search and filters."""
    scan = db.get(Scan, scan_id)
    if scan is None or scan.repository.account_id != account():
        raise HTTPException(status_code=404, detail="Scan not found.")

    all_findings = list(
        db.scalars(select(Finding).where(Finding.scan_id == scan_id).order_by(desc(Finding.risk_score))).all()
    )
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    analyzer_counter: Counter[str] = Counter()
    for f in all_findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        analyzer_counter[f.analyzer] += 1

    filtered = all_findings
    if severity and severity.lower() != "all":
        sev_target = severity.lower()
        filtered = [f for f in filtered if f.severity == sev_target]
    if analyzer and analyzer.lower() != "all":
        ana_target = analyzer.lower()
        filtered = [f for f in filtered if f.analyzer == ana_target or ana_target in (f.merged_analyzers or [])]
    if cluster_id is not None:
        filtered = [f for f in filtered if f.cluster_id == cluster_id]
    if search and search.strip():
        q = search.strip().lower()
        filtered = [
            f
            for f in filtered
            if q in f.title.lower()
            or q in f.rule_id.lower()
            or q in f.file_path.lower()
            or q in f.description.lower()
            or (f.cwe_id and q in f.cwe_id.lower())
        ]

    clusters = ((scan.ml_summary or {}).get("clustering") or {}).get("clusters") or []
    return FindingListResponse(
        scan_id=scan_id,
        total=len(all_findings),
        filtered_total=len(filtered),
        severity_counts=sev_counts,
        analyzer_counts=dict(analyzer_counter),
        clusters=clusters,
        findings=[FindingResponse.model_validate(f) for f in filtered],
    )


@router.get("/finding/{finding_id}", response_model=FindingResponse, tags=["Findings"])
def get_finding_detail(finding_id: str, db: Db) -> FindingResponse:
    """Return full detail for a single finding including context, heuristic factors, and AI assessment."""
    finding = db.get(Finding, finding_id)
    if finding is None or finding.scan.repository.account_id != account():
        raise HTTPException(status_code=404, detail="Finding not found.")
    return FindingResponse.model_validate(finding)


@router.post("/finding/{finding_id}/explain", response_model=FindingResponse, tags=["Findings"])
def explain_finding(finding_id: str, db: Db) -> FindingResponse:
    """Generate or refresh a Pydantic-validated AI explanation (or deterministic fallback) for a finding."""
    finding = db.get(Finding, finding_id)
    if finding is None or finding.scan.repository.account_id != account():
        raise HTTPException(status_code=404, detail="Finding not found.")

    if get_settings().app_env == "production":
        raise HTTPException(403, "On-demand AI refresh disabled during public beta.")
    explanation = generate_finding_explanation(
        {
            "analyzer": finding.analyzer,
            "rule_id": finding.rule_id,
            "title": finding.title,
            "description": finding.description,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "file_path": finding.file_path,
            "start_line": finding.start_line,
            "end_line": finding.end_line,
            "cwe_id": finding.cwe_id,
            "evidence": finding.evidence,
            "code_snippet": finding.code_snippet,
            "context_info": finding.context_info,
            "remediation": finding.remediation,
            "is_secret": finding.is_secret,
        }
    )
    finding.ai_explanation = explanation.model_dump()
    db.commit()
    db.refresh(finding)
    return FindingResponse.model_validate(finding)


@router.get("/reports/{scan_id}", tags=["Reports"])
def get_scan_report(
    scan_id: str,
    db: Db,
    format: Literal["json", "html"] = Query(default="json"),
    download: bool = Query(default=False),
):
    """Generate downloadable sanitized JSON or HTML report for a scan."""
    scan = db.get(Scan, scan_id)
    if scan is None or scan.repository.account_id != account():
        raise HTTPException(status_code=404, detail="Scan not found.")
    repo = scan.repository
    findings = list(
        db.scalars(select(Finding).where(Finding.scan_id == scan_id).order_by(desc(Finding.risk_score))).all()
    )
    safe_filename = f"repocooked-{repo.name}-{scan.id[:8]}"

    if format == "html":
        html_content = build_html_report(repo, scan, findings)
        headers = {"X-Content-Type-Options": "nosniff"}
        if download:
            headers["Content-Disposition"] = f'attachment; filename="{safe_filename}.html"'
        return HTMLResponse(content=html_content, headers=headers)

    payload = build_json_report(repo, scan, findings)
    headers = {"X-Content-Type-Options": "nosniff"}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="{safe_filename}.json"'
    return JSONResponse(content=payload, headers=headers)


@router.get("/dashboard/summary", response_model=DashboardSummaryResponse, tags=["Dashboard"])
def get_dashboard_summary(db: Db) -> DashboardSummaryResponse:
    """Aggregate real metrics across scanned repositories for the main dashboard."""
    repos = list(db.scalars(select(Repository).where(Repository.account_id == account()).order_by(desc(Repository.created_at))).all())
    scans = list(db.scalars(select(Scan).where(Scan.repository.has(Repository.account_id == account())).order_by(desc(Scan.created_at))).all())

    # Use latest completed scan per repository for current security health snapshot
    sev_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    lang_bytes: Counter[str] = Counter()
    repo_health: list[dict] = []
    risk_scores: list[float] = []
    total_findings = 0

    latest = {}
    for item in scans:
        if item.status == "completed":
            latest.setdefault(item.repository_id, item)
    for repo in repos:
        latest_completed = latest.get(repo.id)
        if latest_completed is None:
            continue
        total_findings += latest_completed.total_findings
        risk_scores.append(latest_completed.overall_risk_score)
        for sev in ("critical", "high", "medium", "low"):
            sev_dist[sev] += int((latest_completed.severity_counts or {}).get(sev, 0))
        for item in (latest_completed.detected_languages or {}).get("distribution", []):
            lang_bytes[item["language"]] += int(item.get("bytes", 0))
        repo_health.append(
            {
                "repository_id": repo.id,
                "name": f"{repo.owner}/{repo.name}",
                "scan_id": latest_completed.id,
                "risk_score": latest_completed.overall_risk_score,
                "severity": latest_completed.overall_severity,
                "total_findings": latest_completed.total_findings,
                "completed_tools": sum(a.get("status") == "completed" for a in latest_completed.analyzer_statuses or []),
                "reported_tools": len(latest_completed.analyzer_statuses or []),
                "applicable_tools": coverage(latest_completed.analyzer_statuses or [])["applicable"],
                "health_score": round(max(0, (1.0 - latest_completed.overall_risk_score) * 100)),
                "last_scan_at": latest_completed.completed_at.isoformat() if latest_completed.completed_at else None,
            }
        )

    total_lang_b = sum(lang_bytes.values())
    lang_distribution = [
        {
            "language": lang,
            "bytes": b,
            "percentage": round((b / total_lang_b) * 100, 1) if total_lang_b else 0.0,
        }
        for lang, b in lang_bytes.most_common(10)
    ]

    completed_count = sum(1 for s in scans if s.status == "completed")
    avg_risk = round(sum(risk_scores) / len(risk_scores), 3) if risk_scores else 0.0

    return DashboardSummaryResponse(
        total_repositories=len(repos),
        total_scans=len(scans),
        completed_scans=completed_count,
        total_findings=total_findings,
        critical_findings=sev_dist["critical"],
        high_findings=sev_dist["high"],
        average_risk_score=avg_risk,
        severity_distribution=sev_dist,
        language_distribution=lang_distribution,
        repository_health=sorted(repo_health, key=lambda x: -x["risk_score"])[:12],
        recent_scans=[_scan_to_summary(s, s.repository) for s in scans[:8]],
    )


@router.get("/settings/status", response_model=SettingsStatusResponse, tags=["Settings"])
def get_settings_status(db: Db) -> SettingsStatusResponse:
    """Expose safe non-secret configuration, usage counts, analyzer status, and privacy disclosures."""
    cfg = get_settings()
    repo_count = db.scalar(select(func.count(Repository.id)).where(Repository.account_id == account())) or 0
    scan_count = db.scalar(select(func.count(Scan.id)).where(Scan.repository.has(Repository.account_id == account()))) or 0
    finding_count = db.scalar(select(func.count(Finding.id)).where(Finding.scan.has(Scan.repository.has(Repository.account_id == account())))) or 0

    return SettingsStatusResponse(
        app_name=cfg.app_name,
        app_env=cfg.app_env,
        database_dialect=cfg.database_dialect,
        ai_provider_configured=cfg.ai_provider,
        ai_key_present=cfg.ai_key_configured,
        effective_ai_provider=cfg.effective_ai_provider,
        ai_max_auto_explain=cfg.ai_max_auto_explain_findings,
        github_token_present=bool(cfg.github_token),
        allow_local_samples=cfg.allow_local_samples,
        limits={
            "max_archive_mb": cfg.max_archive_bytes // (1024 * 1024),
            "max_extracted_mb": cfg.max_extracted_bytes // (1024 * 1024),
            "max_files": cfg.max_files,
            "max_file_kb": cfg.max_file_bytes // 1024,
            "analyzer_timeout_seconds": cfg.analyzer_timeout_seconds,
            "scan_total_timeout_seconds": cfg.scan_total_timeout_seconds,
        },
        benchmark=latest_benchmark(),
        analyzers=_production_tools() if cfg.app_env == "production" else get_analyzer_availability(),
        usage={
            "repositories": repo_count,
            "scans": scan_count,
            "findings": finding_count,
        },
        privacy_policy={
            "temp_files_deleted_after_scan": True,
            "executes_repository_code": False,
            "installs_repository_dependencies": False,
            "sends_secrets_to_llm": False,
            "retention_days": cfg.data_retention_days,
            "max_snippet_lines_stored": cfg.max_snippet_lines,
            "summary": (
                "Temporary sources are removed after processing on a best-effort basis. Reports, excerpts "
                "and metadata remain in the local database until manually removed. The retention target "
                "is informational. External AI receives rule metadata only. Check rule identifiers for sensitive values."
            ),
        },
        future_integrations=[
            {
                "name": "GitHub App (Private Repositories & PR Comments)",
                "status": "planned",
                "description": "OAuth/installation-token workflow for private repos and inline PR review threads.",
            },
            {
                "name": "Queue-Based Scan Workers (Redis/Celery)",
                "status": "planned",
                "description": "Move background execution from FastAPI BackgroundTasks to isolated ephemeral worker containers.",
            },
            {
                "name": "Feedback-Driven ML Prioritization",
                "status": "interface_ready",
                "description": "Interfaces defined in app/ml/interfaces.py; requires labeled triage history before training.",
            },
        ],
    )


@router.get("/reports/{scan_id}/baseline", tags=["Reports"])
def get_previous_report(scan_id: str, db: Db):
    """Return the previous completed report for this repository and exact branch."""
    current = db.get(Scan, scan_id)
    if current is None or current.repository.account_id != account():
        raise HTTPException(status_code=404, detail="Scan not found.")
    if current.status != "completed" or not current.branch:
        raise HTTPException(status_code=409, detail="A completed scan with a known branch is required.")
    previous = db.scalar(
        select(Scan)
        .where(
            Scan.repository_id == current.repository_id,
            Scan.branch == current.branch,
            Scan.status == "completed",
            Scan.created_at < current.created_at,
        )
        .order_by(desc(Scan.created_at), desc(Scan.id))
        .limit(1)
    )
    if previous is None:
        raise HTTPException(status_code=404, detail="No earlier completed report for this branch.")
    return get_scan_report(previous.id, format="json", download=False, db=db)

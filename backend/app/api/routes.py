"""REST API endpoints for CodeGuard AI."""

from __future__ import annotations

import asyncio
import logging
import re
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from functools import lru_cache, partial
from threading import BoundedSemaphore
from typing import Annotated, Literal

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Body,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
)
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy import desc, func, select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, defer, joinedload

from app.ai.reasoning_engine import generate_finding_explanation
from app.benchmark import latest as latest_benchmark
from app.core.config import get_settings
from app.core.database import get_db
from app.core.display import coverage
from app.core.production import account, quota_lock
from app.core.security import (
    SecurityValidationError,
    redact_secrets,
    safe_resolve_child,
    validate_branch_name,
    validate_github_repo_url,
)
from app.engines.analyzers import get_all_adapters, get_analyzer_availability
from app.models.entities import Finding, Repository, Scan, Triage
from app.quantum.models import Inventory
from app.quantum.reports import attach
from app.services import github_app


def conventional():
    return Scan.id.not_in(
        select(Inventory.scan_id).where(Inventory.profile == "quantum")
    )


from app.ml.feedback import load_model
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
from app.services import local_jobs
from app.services.interchange import sarif, sbom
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
    profile = (scan.job_options or {}).get("profile", "standard")
    return ScanSummaryResponse(
        profile=profile,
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
        overall_risk_score=None if profile == "quantum" else scan.overall_risk_score,
        overall_severity=None if profile == "quantum" else scan.overall_severity,
        total_findings=scan.total_findings,
        files_scanned=scan.files_scanned,
        severity_counts=scan.severity_counts or {},
        detected_languages=scan.detected_languages or {},
        error_message=scan.error_message,
    )


def _repo_to_response(repo: Repository) -> RepositoryResponse:
    latest = next(
        (s for s in repo.scans if (s.job_options or {}).get("profile") != "quantum"),
        None,
    )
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
def _availability(period):
    return get_analyzer_availability()


@router.get("/health", response_model=HealthResponse, tags=["System"])
def health_check(db: Db, response: Response) -> HealthResponse:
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
        response.status_code = 503

    analyzers = (
        {}
        if cfg.app_env == "production"
        else {
            a["name"]: bool(a["available"])
            for a in _availability(int(time.monotonic() // 60))
        }
    )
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
        desc_text, langs = _SAMPLE_DESCRIPTIONS.get(
            entry.name, ("Local sample repository", ["Unknown"])
        )
        file_count = sum(
            1 for p in entry.rglob("*") if p.is_file() and not p.name.startswith(".")
        )
        items.append(
            SampleRepoResponse(
                name=entry.name,
                description=desc_text,
                languages=langs,
                file_count=file_count,
            )
        )
    return items


def _register_once(db, repo):
    """Recover if concurrent submissions register the same repository."""
    owner, url = repo.account_id, repo.url
    # SQLite legacy mode may commit a top-level SAVEPOINT on release.
    # Start the outer transaction so a rejected scan rolls back registration too.
    conn = db.connection()
    if (
        conn.dialect.name == "sqlite"
        and not conn.connection.driver_connection.in_transaction
    ):
        conn.exec_driver_sql("BEGIN")
    try:
        with db.begin_nested():
            db.add(repo)
            db.flush()
    except IntegrityError:
        existing = db.scalar(
            select(Repository).where(
                Repository.account_id == owner, Repository.url == url
            )
        )
        if existing is None:
            raise
        return existing
    return repo


@router.post(
    "/repos", response_model=RepositoryResponse, status_code=201, tags=["Repositories"]
)
def register_repository(payload: CreateRepoRequest, db: Db) -> RepositoryResponse:
    """Validate and register a GitHub repository URL."""
    cfg = get_settings()
    try:
        parsed = validate_github_repo_url(
            payload.url, allowed_hosts=cfg.allowed_github_host_set
        )
        branch = (
            validate_branch_name(payload.default_branch) or parsed.default_branch_hint
        )
    except SecurityValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if cfg.app_env == "production":
        quota_lock(db)
    existing = db.scalar(
        select(Repository).where(
            Repository.account_id == account(), Repository.url == parsed.canonical_url
        )
    )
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
    repo = _register_once(db, repo)
    db.commit()
    db.refresh(repo)
    return _repo_to_response(repo)


@router.get(
    "/repositories", response_model=list[RepositoryResponse], tags=["Repositories"]
)
def list_repositories(db: Db) -> list[RepositoryResponse]:
    """List tracked repositories with their latest scan summary."""
    repos = list(
        db.scalars(
            select(Repository)
            .where(Repository.account_id == account())
            .order_by(desc(Repository.created_at))
        ).all()
    )
    return [_repo_to_response(r) for r in repos]


_slots = BoundedSemaphore(get_settings().global_queue_limit)
_local_pool = ThreadPoolExecutor(
    max_workers=get_settings().local_concurrency, thread_name_prefix="local-scan"
)


async def local_scan(scan_id, **options):
    # Wait asynchronously so queued work cannot consume the API thread pool.
    try:
        future = _local_pool.submit(partial(local_jobs.run, scan_id, execute_scan_job))
    except Exception:
        _slots.release()
        raise
    future.add_done_callback(lambda _: _slots.release())
    await asyncio.shield(asyncio.wrap_future(future))


@router.post(
    "/scans/zip", response_model=ScanSummaryResponse, status_code=202, tags=["Scans"]
)
async def upload_zip(request: Request, background_tasks: BackgroundTasks, db: Db):
    from starlette.concurrency import run_in_threadpool

    from app.engines import uploads

    options = request.headers.get("X-Scan-Options", "{}")
    if len(options) > 4096:
        raise HTTPException(400, "Scan options too large.")
    try:
        payload = CreateScanRequest.model_validate_json(options)
    except ValueError:
        raise HTTPException(422, "Invalid ZIP scan options.") from None
    if (
        any(
            x is not None
            for x in (
                payload.url,
                payload.sample_name,
                payload.repository_id,
                payload.branch,
                payload.pull_request,
            )
        )
        or payload.github_app
    ):
        raise HTTPException(400, "ZIP cannot be combined with another source.")
    token = request.headers.get("X-Upload-ID")
    if token is not None:
        request.state.upload_id = upload_scan_id(token)
    key, digest = await uploads.receive(request, get_settings())
    request.state.archive = (key, digest)
    try:
        return await run_in_threadpool(
            create_scan, payload, request, background_tasks, db
        )
    except BaseException:
        if not getattr(request.state, "committed", False):
            uploads.remove(key)
        raise


@router.post(
    "/scans", response_model=ScanSummaryResponse, status_code=202, tags=["Scans"]
)
def create_scan(
    payload: CreateScanRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Db,
) -> ScanSummaryResponse:
    """Queue a background repository security scan (never blocks HTTP response)."""
    archive = getattr(request.state, "archive", None) if request is not None else None
    if (
        sum(
            v is not None
            for v in (payload.url, payload.repository_id, payload.sample_name, archive)
        )
        != 1
    ):
        raise HTTPException(status_code=400, detail="Choose exactly one source.")
    if payload.profile == "quantum":
        payload.selected_analyzers = None
        payload.enable_ai = False
        payload.check_lock_advisories = False
    if payload.profile != "standard" and (
        payload.github_app or get_settings().app_env == "production"
    ):
        raise HTTPException(
            400, "Quantum readiness is available to local sample and public URL scans."
        )
    if payload.selected_analyzers == []:
        raise HTTPException(status_code=400, detail="Select at least one tool.")
    if payload.selected_analyzers:
        names = {name.strip().lower() for name in payload.selected_analyzers}
        if names - {adapter.name for adapter in get_all_adapters()}:
            raise HTTPException(400, "Unknown analyzer selection.")
        payload.selected_analyzers = sorted(names)
    cfg = get_settings()
    sha = None
    grant = None
    extra = {}
    if payload.pull_request and not payload.github_app and cfg.app_env != "production":
        if not payload.url or payload.branch:
            raise HTTPException(400, "Choose a public repository root and PR number.")
        extra = {"public_pr": payload.pull_request}
    elif payload.github_app or payload.pull_request:
        if not payload.url or (payload.pull_request and payload.branch):
            raise HTTPException(400, "Use a GitHub URL and select either branch or PR.")
        try:
            parsed = validate_github_repo_url(payload.url, allowed_hosts={"github.com"})
            ref = validate_branch_name(payload.branch) or parsed.default_branch_hint
        except SecurityValidationError as exc:
            raise HTTPException(400, str(exc)) from exc
        sha, github_id, grant = github_app.prepare(
            cfg, request, parsed, ref, payload.pull_request
        )
        extra = {"pr": payload.pull_request, "github_id": github_id}
    if cfg.app_env == "production":
        quota_lock(db)
    repo: Repository | None = None
    sample_name: str | None = None
    branch: str | None = None

    try:
        if archive:
            key, digest = archive
            extra["archive_key"] = key
            upload_id = getattr(request.state, "upload_id", None)
            if upload_id and db.get(Scan, upload_id):
                raise HTTPException(409, "Upload already submitted.")
            canonical = "zip://" + digest
            repo = db.scalar(
                select(Repository).where(
                    Repository.account_id == account(), Repository.url == canonical
                )
            )
            if repo is None:
                repo = _register_once(
                    db,
                    Repository(
                        account_id=account(),
                        name="archive-" + digest[:12],
                        owner="uploads",
                        url=canonical,
                        default_branch="main",
                        source_type="zip",
                        languages={},
                    ),
                )
            branch = "main"
        elif payload.sample_name:
            if not cfg.allow_local_samples:
                raise HTTPException(
                    status_code=403, detail="Local sample scanning is disabled."
                )
            clean_sample = payload.sample_name.strip()
            if (
                not clean_sample
                or clean_sample.startswith(".")
                or "/" in clean_sample
                or chr(92) in clean_sample
            ):
                raise HTTPException(status_code=400, detail="Invalid sample name.")
            sample_dir = safe_resolve_child(cfg.samples_dir, clean_sample)
            if not sample_dir.is_dir():
                raise HTTPException(
                    status_code=404,
                    detail=f"Sample repository '{clean_sample}' not found.",
                )
            sample_name = clean_sample
            canonical = f"sample://{clean_sample}"
            repo = db.scalar(
                select(Repository).where(
                    Repository.account_id == account(), Repository.url == canonical
                )
            )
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
                repo = _register_once(db, repo)
            branch = "main"
        elif payload.repository_id:
            repo = db.get(Repository, payload.repository_id)
            if repo is None or repo.account_id != account():
                raise HTTPException(status_code=404, detail="Repository not found.")
            if repo.source_type == "zip":
                raise HTTPException(400, "Upload the ZIP again to rescan.")
            branch = validate_branch_name(payload.branch)
            if repo.source_type == "sample":
                if not cfg.allow_local_samples:
                    raise HTTPException(
                        status_code=403, detail="Local samples are disabled."
                    )
                branch = "main"
                sample_name = repo.url.removeprefix("sample://")
        elif payload.url:
            parsed = validate_github_repo_url(
                payload.url, allowed_hosts=cfg.allowed_github_host_set
            )
            branch = validate_branch_name(payload.branch) or parsed.default_branch_hint
            if extra.get("public_pr") and branch:
                raise HTTPException(
                    400, "Choose a repository root without a branch for PR review."
                )
            repo = db.scalar(
                select(Repository).where(
                    Repository.account_id == account(),
                    Repository.url == parsed.canonical_url,
                )
            )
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
                repo = _register_once(db, repo)
        else:
            raise HTTPException(
                status_code=400,
                detail="Provide 'url', 'repository_id', or an allowlisted 'sample_name'.",
            )
    except SecurityValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if cfg.app_env == "production":
        own = Scan.repository.has(Repository.account_id == account())
        active = Scan.status.in_(["queued", "running"])
        if db.scalar(select(func.count(Scan.id)).where(own, active)):
            raise HTTPException(429, "One active scan per account.")
        if (
            db.scalar(
                select(func.count(Scan.id)).where(
                    own, Scan.created_at >= datetime.now(UTC) - timedelta(days=1)
                )
            )
            >= cfg.daily_scan_limit
        ):
            raise HTTPException(429, "Daily scan quota reached.")
        if (
            db.scalar(select(func.count(Scan.id)).where(active))
            >= cfg.global_queue_limit
        ):
            raise HTTPException(503, "Scan queue full. Try later.")
    scan = Scan(
        id=upload_id if archive else None,
        job_options={
            **extra,
            "profile": payload.profile,
            "check_lock_advisories": payload.check_lock_advisories,
            "scan_mode": payload.scan_mode,
            "sample_name": sample_name,
            "enable_ai": payload.enable_ai,
            "selected_analyzers": payload.selected_analyzers,
        },
        repository_id=repo.id,
        status="queued",
        progress_stage="Queued for analysis",
        progress_percent=5,
        branch=sha if grant else branch,
        severity_counts={"critical": 0, "high": 0, "medium": 0, "low": 0},
        detected_languages={},
        analyzer_statuses=[],
        intelligence_summary={},
        ml_summary={},
    )
    db.add(scan)
    if payload.profile != "standard":
        db.flush()
        db.add(Inventory(scan_id=scan.id, profile=payload.profile))
    if grant:
        from redis.exceptions import RedisError

        from app.worker import cache

        db.flush()
        try:
            cache().set("access:" + scan.id, grant, ex=3000)
        except RedisError:
            raise HTTPException(503, "Scan queue unavailable.") from None
    local = cfg.app_env != "production"
    if local and not _slots.acquire(blocking=False):
        raise HTTPException(
            503, "Local scan queue full. Try again when a scan finishes."
        )
    try:
        db.commit()
        if archive:
            request.state.committed = True
        db.refresh(scan)
    except Exception:
        if local:
            _slots.release()
        raise

    if cfg.app_env == "production":
        return _scan_to_summary(scan, repo)
    background_tasks.add_task(
        local_scan,
        scan.id,
        sample_name=sample_name,
        enable_ai=payload.enable_ai,
        selected_analyzers=payload.selected_analyzers,
    )
    return _scan_to_summary(scan, repo)


@router.get("/scans", response_model=list[ScanSummaryResponse], tags=["Scans"])
def list_scans(
    db: Db, limit: int = Query(default=25, ge=1, le=100)
) -> list[ScanSummaryResponse]:
    """List recent repository scans."""
    scans = list(
        db.scalars(
            select(Scan)
            .options(
                joinedload(Scan.repository),
                defer(Scan.intelligence_summary),
                defer(Scan.ml_summary),
                defer(Scan.analyzer_statuses),
            )
            .where(
                conventional(), Scan.repository.has(Repository.account_id == account())
            )
            .order_by(desc(Scan.created_at))
            .limit(limit)
        ).all()
    )
    return [_scan_to_summary(s, s.repository) for s in scans]


def upload_scan_id(token: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{32}", token):
        raise HTTPException(400, "Invalid upload identifier.")
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"repocooked:zip:{account()}:{token}"))


@router.post("/scans/zip/{token}/cancel", tags=["Scans"])
def cancel_upload(token: str, db: Db):
    return cancel_scan(upload_scan_id(token), db)


@router.post("/scans/{scan_id}/cancel", tags=["Scans"])
def cancel_scan(scan_id: str, db: Db):
    scan = db.get(Scan, scan_id)
    if (
        not scan
        or scan.repository.account_id != account()
        or (
            get_settings().app_env == "production"
            and scan.repository.source_type != "zip"
        )
    ):
        raise HTTPException(404, "Scan not found.")
    if scan.status != "cancelled" and not local_jobs.cancel(db, scan):
        raise HTTPException(409, "Scan already finished.")
    return {"id": scan_id, "status": "cancelled"}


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


@router.get(
    "/findings/{scan_id}", response_model=FindingListResponse, tags=["Findings"]
)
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
        db.scalars(
            select(Finding)
            .where(Finding.scan_id == scan_id)
            .order_by(desc(Finding.risk_score))
        ).all()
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
        filtered = [
            f
            for f in filtered
            if f.analyzer == ana_target or ana_target in (f.merged_analyzers or [])
        ]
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
    model = load_model(db, account())
    decisions = {
        row.finding_id: row
        for row in db.scalars(
            select(Triage)
            .join(Finding, Finding.id == Triage.finding_id)
            .where(Finding.scan_id == scan_id)
        )
    }
    ranked = model.rank(
        [FindingResponse.model_validate(f).model_dump() for f in filtered]
    )
    for item in ranked:
        decision = decisions.get(item["id"])
        if decision:
            item.update(
                actionable=decision.actionable, suppression_reason=decision.reason
            )
    return FindingListResponse(
        feedback_count=model.count,
        feedback_active=model.is_trained,
        scan_id=scan_id,
        total=len(all_findings),
        filtered_total=len(filtered),
        severity_counts=sev_counts,
        analyzer_counts=dict(analyzer_counter),
        clusters=clusters,
        findings=ranked,
    )


@router.get("/finding/{finding_id}", response_model=FindingResponse, tags=["Findings"])
def get_finding_detail(finding_id: str, db: Db) -> FindingResponse:
    """Return full detail for a single finding including context, heuristic factors, and AI assessment."""
    finding = db.get(Finding, finding_id)
    if finding is None or finding.scan.repository.account_id != account():
        raise HTTPException(status_code=404, detail="Finding not found.")
    item = FindingResponse.model_validate(finding)
    feedback = db.get(Triage, finding_id)
    item.actionable = feedback.actionable if feedback else None
    item.suppression_reason = feedback.reason if feedback else None
    item.pull_request = (finding.scan.job_options or {}).get("pr")
    return item


@router.post("/finding/{finding_id}/feedback", response_model=FindingResponse)
def feedback(
    finding_id: str,
    label: Literal["actionable", "false_positive", "clear", "suppress"],
    db: Db,
    reason: str | None = Body(None, embed=True, max_length=500),
):
    get_finding_detail(finding_id, db)
    if label == "clear":
        old = db.get(Triage, finding_id)
        if old:
            db.delete(old)
    else:
        note = (reason or "").strip()
        if label == "suppress" and not note:
            raise HTTPException(422, "A reason is required to suppress a finding.")
        db.merge(
            Triage(
                finding_id=finding_id,
                actionable=label == "actionable",
                reason=redact_secrets(note) if note else None,
            )
        )
    db.commit()
    return get_finding_detail(finding_id, db)


@router.post("/finding/{finding_id}/comment")
def post_comment(finding_id: str, request: Request, db: Db):
    get_finding_detail(finding_id, db)
    return github_app.comment(get_settings(), request, db.get(Finding, finding_id))


@router.post(
    "/finding/{finding_id}/explain", response_model=FindingResponse, tags=["Findings"]
)
def explain_finding(finding_id: str, db: Db) -> FindingResponse:
    """Generate or refresh a Pydantic-validated AI explanation (or deterministic fallback) for a finding."""
    finding = db.get(Finding, finding_id)
    if finding is None or finding.scan.repository.account_id != account():
        raise HTTPException(status_code=404, detail="Finding not found.")

    if get_settings().app_env == "production":
        raise HTTPException(403, "On-demand AI refresh disabled during public beta.")
    explanation = generate_finding_explanation(
        {
            "category": finding.category,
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
    return get_finding_detail(finding_id, db)


@router.get("/reports/{scan_id}", tags=["Reports"])
def get_scan_report(
    scan_id: str,
    db: Db,
    format: Literal["json", "html", "sarif", "sbom"] = Query(default="json"),
    download: bool = Query(default=False),
):
    """Generate a report from a stored scan."""
    scan = db.get(Scan, scan_id)
    if scan is None or scan.repository.account_id != account():
        raise HTTPException(status_code=404, detail="Scan not found.")
    repo = scan.repository
    if (scan.job_options or {}).get("profile") == "quantum" and format in {
        "html",
        "sbom",
    }:
        raise HTTPException(
            409, "Use the dedicated quantum inventory or CBOM export for this scan."
        )
    if format in {"sarif", "sbom"}:
        if scan.status not in {"completed", "partial"}:
            raise HTTPException(409, "A completed scan is required.")
        if format == "sbom":
            payload, suffix = sbom(scan), "cdx.json"
        else:
            rows = db.scalars(
                select(Finding)
                .where(Finding.scan_id == scan_id)
                .order_by(Finding.file_path, Finding.start_line, Finding.rule_id)
            )
            payload, suffix = attach(db, scan, sarif(scan, rows), "sarif"), "sarif"
        headers = {"X-Content-Type-Options": "nosniff"}
        if download:
            headers["Content-Disposition"] = (
                f'attachment; filename="repocooked-{scan.id[:8]}.{suffix}"'
            )
        return JSONResponse(content=payload, headers=headers)
    findings = list(
        db.scalars(
            select(Finding)
            .where(Finding.scan_id == scan_id)
            .order_by(desc(Finding.risk_score))
        ).all()
    )
    # Download headers must be ASCII even when local directory names are not.
    label = re.sub(r"[^A-Za-z0-9._-]", "_", repo.name)[:120]
    safe_filename = f"repocooked-{label}-{scan.id[:8]}"

    if format == "html":
        html_content = build_html_report(repo, scan, findings)
        headers = {"X-Content-Type-Options": "nosniff"}
        if download:
            headers["Content-Disposition"] = (
                f'attachment; filename="{safe_filename}.html"'
            )
        return HTMLResponse(content=html_content, headers=headers)

    payload = attach(db, scan, build_json_report(repo, scan, findings), "json")
    headers = {"X-Content-Type-Options": "nosniff"}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="{safe_filename}.json"'
    return JSONResponse(content=payload, headers=headers)


_dashboard_cache = {}
_dashboard_generation = 0


def invalidate_dashboard():
    global _dashboard_generation
    _dashboard_generation += 1
    _dashboard_cache.clear()


@router.get(
    "/dashboard/summary", response_model=DashboardSummaryResponse, tags=["Dashboard"]
)
def get_dashboard_summary(db: Db) -> DashboardSummaryResponse | Response:
    """Short-lived per-owner summaries, invalidated after local writes."""
    owner = account()
    key = (db.get_bind(), owner, _dashboard_generation)
    local = get_settings().app_env != "production"
    cached = _dashboard_cache.get(key) if local else None
    if cached and cached[0] > time.monotonic():
        return Response(content=cached[1], media_type="application/json")

    # Indexed lookup per repository avoids ranking every historical scan.
    own = Repository.account_id == owner
    by_repo = (Scan.repository_id == Repository.id) & conventional()
    complete = Scan.status == "completed"

    def per_repo(column, *filters):
        return select(column).where(by_repo, *filters).correlate(Repository)

    latest_id = (
        per_repo(Scan.id, complete)
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(1)
    )
    rows = db.execute(
        select(
            Repository,
            Scan,
            per_repo(func.count()).scalar_subquery(),
            per_repo(func.count(), complete).scalar_subquery(),
        )
        .outerjoin(Scan, Scan.id == latest_id.scalar_subquery())
        .where(own)
        .options(
            defer(Scan.intelligence_summary),
            defer(Scan.ml_summary),
            defer(Scan.job_options),
        )
        .order_by(desc(Repository.created_at))
    ).all()
    recent = db.scalars(
        select(Scan)
        .join(Repository)
        .where(own, conventional())
        .options(
            defer(Scan.intelligence_summary),
            defer(Scan.ml_summary),
            defer(Scan.analyzer_statuses),
            joinedload(Scan.repository),
        )
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(8)
    ).all()

    # Use latest completed scan per repository for current security health snapshot
    sev_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    lang_bytes: Counter[str] = Counter()
    repo_health: list[dict] = []
    risk_scores: list[float] = []
    total_findings = 0

    for repo, latest_completed, _, _ in rows:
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
                "completed_tools": sum(
                    a.get("status") == "completed"
                    for a in latest_completed.analyzer_statuses or []
                ),
                "reported_tools": len(latest_completed.analyzer_statuses or []),
                "applicable_tools": coverage(latest_completed.analyzer_statuses or [])[
                    "applicable"
                ],
                "health_score": round(
                    max(0, (1.0 - latest_completed.overall_risk_score) * 100)
                ),
                "last_scan_at": latest_completed.completed_at.isoformat()
                if latest_completed.completed_at
                else None,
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

    completed_count = sum(row[3] for row in rows)
    avg_risk = round(sum(risk_scores) / len(risk_scores), 3) if risk_scores else 0.0

    result = DashboardSummaryResponse(
        total_repositories=len(rows),
        total_scans=sum(row[2] for row in rows),
        completed_scans=completed_count,
        total_findings=total_findings,
        critical_findings=sev_dist["critical"],
        high_findings=sev_dist["high"],
        average_risk_score=avg_risk,
        severity_distribution=sev_dist,
        language_distribution=lang_distribution,
        repository_health=sorted(repo_health, key=lambda x: -x["risk_score"])[:12],
        recent_scans=[_scan_to_summary(s, s.repository) for s in recent],
    )
    if local and key[2] == _dashboard_generation:
        if len(_dashboard_cache) >= 32:
            _dashboard_cache.clear()
        # Serialize the validated response once. Never share response headers.
        payload = result.model_dump_json(by_alias=True).encode()
        _dashboard_cache[key] = (time.monotonic() + 1.0, payload)
        return Response(content=payload, media_type="application/json")
    return result


@router.get(
    "/settings/status", response_model=SettingsStatusResponse, tags=["Settings"]
)
def get_settings_status(db: Db, probe: bool = True) -> SettingsStatusResponse:
    """Expose safe non-secret configuration, usage counts, analyzer status, and privacy disclosures."""
    cfg = get_settings()
    repo_count = (
        db.scalar(
            select(func.count(Repository.id)).where(Repository.account_id == account())
        )
        or 0
    )
    scan_count = (
        db.scalar(
            select(func.count(Scan.id)).where(
                Scan.repository.has(Repository.account_id == account())
            )
        )
        or 0
    )
    finding_count = (
        db.scalar(
            select(func.count(Finding.id)).where(
                Finding.scan.has(
                    Scan.repository.has(Repository.account_id == account())
                )
            )
        )
        or 0
    )

    return SettingsStatusResponse(
        offline_runner=bool(cfg.sandbox_image),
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
            "tool_memory_mb": cfg.tool_memory_mb,
            "tool_cpu_seconds": cfg.tool_cpu_seconds,
            "tool_scratch_mb": cfg.tool_scratch_mb,
            "max_archive_mb": cfg.max_archive_bytes // (1024 * 1024),
            "max_extracted_mb": cfg.max_extracted_bytes // (1024 * 1024),
            "max_files": cfg.max_files,
            "max_parsed_files": cfg.max_parsed_files,
            "local_concurrency": cfg.local_concurrency,
            "analyzer_concurrency": cfg.analyzer_concurrency,
            "max_file_kb": cfg.max_file_bytes // 1024,
            "analyzer_timeout_seconds": cfg.analyzer_timeout_seconds,
            "scan_total_timeout_seconds": cfg.scan_total_timeout_seconds,
        },
        benchmark=latest_benchmark(),
        analyzers=_availability(int(time.monotonic() // 60)) if probe else [],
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
        github_app_enabled=bool(cfg.app_env == "production" and cfg.github_app_id),
    )


@router.get("/reports/{scan_id}/baseline", tags=["Reports"])
def get_previous_report(scan_id: str, db: Db):
    """Return the previous completed report for this repository and exact branch."""
    current = db.get(Scan, scan_id)
    if current is None or current.repository.account_id != account():
        raise HTTPException(status_code=404, detail="Scan not found.")
    if current.status != "completed" or not current.branch:
        raise HTTPException(
            status_code=409, detail="A completed scan with a known branch is required."
        )
    previous = db.scalar(
        select(Scan)
        .where(
            Scan.repository_id == current.repository_id,
            Scan.branch == current.branch,
            Scan.status == "completed",
            conventional(),
            Scan.created_at < current.created_at,
        )
        .order_by(desc(Scan.created_at), desc(Scan.id))
        .limit(1)
    )
    if previous is None:
        raise HTTPException(
            status_code=404, detail="No earlier completed report for this branch."
        )
    return get_scan_report(previous.id, format="json", download=False, db=db)

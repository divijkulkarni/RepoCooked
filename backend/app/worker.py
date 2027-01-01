"""Postgres outbox, Redis transport and one scan per Celery container."""

import os
import re
import shutil
import signal
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from celery import Celery
from celery.worker import state
from kombu.exceptions import OperationalError
from redis import Redis, RedisError
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models.entities import Scan

cfg = get_settings()
queue = Celery("repocooked", broker=cfg.redis_url)
queue.conf.update(
    task_default_queue="scans",
    worker_prefetch_multiplier=1,
    task_ignore_result=True,
    accept_content=["json"],
    task_serializer="json",
    worker_enable_remote_control=False,
    worker_disable_prefetch=True,
    task_publish_retry=False,
    broker_connection_retry_on_startup=True,
)


def cache():
    return Redis.from_url(cfg.redis_url, socket_connect_timeout=3, socket_timeout=3)


def expire_waiting(db, now):
    deadline = now - timedelta(seconds=cfg.queue_wait_seconds)
    return db.execute(
        update(Scan)
        .where(Scan.status == "queued", Scan.created_at < deadline)
        .values(
            status="failed",
            completed_at=now,
            progress_stage="Queue deadline exceeded",
            error_message="Worker unavailable before queue deadline. Resubmit the scan.",
        )
    ).rowcount


def publish():
    """Reconcile committed jobs even after API or broker restarts."""
    now = datetime.now(UTC)
    with SessionLocal.begin() as db:
        db.execute(
            delete(Scan).where(
                Scan.status.in_(["completed", "partial", "failed", "cancelled"]),
                Scan.created_at < now - timedelta(days=cfg.data_retention_days),
            )
        )
        db.execute(
            update(Scan)
            .where(
                Scan.status == "running",
                Scan.started_at
                < now - timedelta(seconds=cfg.scan_total_timeout_seconds + 60),
            )
            .values(
                status="failed", completed_at=now, error_message="Worker interrupted."
            )
        )
        expire_waiting(db, now)
        if db.scalar(select(Scan.id).where(Scan.status == "running").limit(1)):
            return
        jobs = list(
            db.scalars(
                select(Scan.id)
                .where(Scan.status == "queued")
                .order_by(Scan.created_at, Scan.id)
                .limit(1)
            )
        )
    broker = cache()
    for sid in jobs:
        if broker.set("sent:" + sid, "1", nx=True, ex=60):
            try:
                run.delay(sid)
            except Exception:
                broker.delete("sent:" + sid)
                raise


@queue.task(name="repocooked.scan")
def run(sid):
    # A transaction-scoped PostgreSQL lock spans the child process. The
    # committed claim stays visible to cancellation and restart recovery.
    with SessionLocal.begin() as guard:
        if guard.get_bind().dialect.name == "postgresql" and not guard.scalar(
            text("SELECT pg_try_advisory_xact_lock(782420)")
        ):
            return
        _run_one(sid)


def clean_snapshots(root):
    """Only the exclusive one-shot worker can reclaim these temporary trees."""
    for entry in root.iterdir():
        if (
            re.fullmatch(r"(?:codeguard_repo_|rc_delta_)[a-z0-9_]{8}", entry.name)
            and not entry.is_symlink()
            and entry.is_dir()
        ):
            shutil.rmtree(entry)


def should_abort(status):
    # The child still has to run its cleanup after committing the terminal result.
    return status is None or status == "cancelled"


def _run_one(sid):
    with SessionLocal.begin() as db:
        expire_waiting(db, datetime.now(UTC))
        claimed = db.execute(
            update(Scan)
            .where(Scan.id == sid, Scan.status == "queued")
            .values(status="running", started_at=datetime.now(UTC))
        ).rowcount
    if not claimed:
        return
    try:
        if cfg.app_env == "production":
            clean_snapshots(Path("/snapshots"))
        proc = subprocess.Popen(
            [sys.executable, "-m", "app.worker", "execute", sid], start_new_session=True
        )
        try:
            deadline = time.monotonic() + cfg.scan_total_timeout_seconds
            while proc.poll() is None:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                try:
                    proc.wait(timeout=min(3, left))
                except subprocess.TimeoutExpired:
                    with SessionLocal() as db:
                        if should_abort(
                            db.scalar(select(Scan.status).where(Scan.id == sid))
                        ):
                            break
        finally:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
    finally:
        state.should_stop = 0
        if cfg.app_env == "production":
            try:
                clean_snapshots(Path("/snapshots"))
            except OSError as error:
                print("Snapshot cleanup failed", type(error).__name__, flush=True)
        with SessionLocal.begin() as db:
            from app.engines import uploads

            row = db.get(Scan, sid)
            if row:
                uploads.remove((row.job_options or {}).get("archive_key"))
            db.execute(
                update(Scan)
                .where(Scan.id == sid, Scan.status == "running")
                .values(
                    status="failed",
                    completed_at=datetime.now(UTC),
                    error_message="Worker failed, access expired or deadline exceeded. Resubmit the scan.",
                )
            )


def execute(sid):
    from app.services.scan_service import execute_scan_job

    with SessionLocal() as db:
        opts = db.get(Scan, sid).job_options
    token = None
    if opts.get("github_id"):
        token = cache().getdel("access:" + sid)
        if not token:
            return
        token = token.decode()
    execute_scan_job(
        sid,
        installation_token=token,
        **{
            k: opts[k]
            for k in ("sample_name", "enable_ai", "selected_analyzers")
            if k in opts
        },
    )


if __name__ == "__main__":
    if cfg.app_env != "production":
        raise RuntimeError("Production worker only.")
    if sys.argv[1] == "execute":
        execute(sys.argv[2])
    elif sys.argv[1] == "publish":
        while True:
            try:
                publish()
            except (
                SQLAlchemyError,
                RedisError,
                OperationalError,
                OSError,
                RuntimeError,
                ValueError,
            ) as error:
                print("Dispatch unavailable:", type(error).__name__, flush=True)
            time.sleep(3)


def save_result(db, scan, result, cfg):
    from app.models.entities import Finding
    from app.sandbox import FIELDS
    from app.schemas.api import FindingResponse, ScanDetailResponse

    detail = ScanDetailResponse.model_validate(result["scan"])
    rows = result["rows"]
    if (
        detail.status not in {"completed", "partial", "failed"}
        or not isinstance(rows, list)
        or len(rows) != detail.total_findings
        or len(rows) > 10000
    ):
        raise ValueError("Invalid result")
    values = detail.model_dump()
    for field in FIELDS:
        setattr(scan, field, values[field])
    scan.repository.languages = detail.detected_languages
    scan.repository.default_branch = str(result["default_branch"])[:120]
    generated = explained = 0
    for i, raw in enumerate(rows):
        item = FindingResponse.model_validate(raw).model_dump(
            exclude={"id", "scan_id", "created_at", "ai_explanation", "source_type"}
        )
        item = {k: v for k, v in item.items() if k in Finding.__table__.columns}
        finding = Finding(scan_id=scan.id, **item)
        if scan.job_options.get("enable_ai") and i < cfg.ai_max_auto_explain_findings:
            from app.ai.reasoning_engine import generate_finding_explanation

            finding.ai_explanation = generate_finding_explanation(
                item, settings=cfg
            ).model_dump()
            generated += int(finding.ai_explanation["is_ai_generated"])
            explained += 1
        db.add(finding)
    scan.ml_summary = dict(
        detail.ml_summary,
        ai_explanations_generated=generated,
        local_explanations_generated=explained - generated,
        ai_provider_effective=cfg.effective_ai_provider,
    )
    scan.progress_percent = 100
    scan.completed_at = scan.repository.last_scan_at = datetime.now(UTC)
    scan.duration_seconds = (scan.completed_at - scan.started_at).total_seconds()
    db.commit()

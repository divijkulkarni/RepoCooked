"""Recoverable local jobs. SQL owns state. In-memory events only accelerate cancellation."""

import asyncio
import logging
import os
import shutil
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select, update
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.core.limits import scan_workspace
from app.engines import uploads
from app.models.entities import Repository, Scan

log = logging.getLogger(__name__)
_active = {}
_lock = threading.Lock()


class LostClaim(Exception):
    pass


def _owned(sid, token):
    return (
        Scan.id == sid,
        Scan.status == "running",
        Scan.job_options["_lease"].as_string() == token,
    )


def claim(db, sid, now):
    opts = db.scalar(
        select(Scan.job_options).where(
            Scan.id == sid,
            Scan.status == "queued",
            Scan.repository.has(Repository.account_id == "local"),
        )
    )
    if (
        opts is None
        or "sample_name" not in opts
        or opts.get("github_id")
        or opts.get("_ready", 0) > now
    ):
        return None
    token = uuid.uuid4().hex
    opts = {
        **opts,
        "_lease": token,
        "_attempt": opts.get("_attempt", 0) + 1,
        "_expires": now + 45,
    }
    result = db.execute(
        update(Scan)
        .where(Scan.id == sid, Scan.status == "queued")
        .values(
            status="running",
            started_at=datetime.now(UTC),
            job_options=opts,
            error_message=None,
            progress_percent=5,
            progress_stage="Starting local scan",
        )
    )
    return opts if result.rowcount else None


def commit(db):
    """Fence every writer, including final finding insertion and exception handling."""
    if "upload_job" in db.info:
        with db.no_autoflush:
            if (
                db.scalar(
                    select(Scan.status)
                    .where(Scan.id == db.info["upload_job"])
                    .with_for_update()
                )
                != "running"
            ):
                db.rollback()
                raise LostClaim()
    if "lease" in db.info:
        sid, token, stop = db.info["lease"]
        with db.no_autoflush:
            if (
                stop.is_set()
                or not db.execute(
                    update(Scan)
                    .where(*_owned(sid, token))
                    .values(status="running")
                    .execution_options(synchronize_session=False)
                ).rowcount
            ):
                db.rollback()
                raise LostClaim()
    db.commit()


def retry(db, sid, opts, now, reason, *, stale=False):
    attempt = opts.get("_attempt", 1)
    retryable = attempt <= get_settings().local_retries
    predicate = list(_owned(sid, opts["_lease"]))
    if stale:
        predicate.append(Scan.job_options["_expires"].as_float() <= now)
    updated = dict(opts, _ready=now + min(30, 2**attempt))
    updated.pop("_lease", None)
    updated.pop("_expires", None)
    return db.execute(
        update(Scan)
        .where(*predicate)
        .values(
            status="queued" if retryable else "failed",
            job_options=updated,
            progress_stage="Waiting to retry" if retryable else "Retry limit reached",
            progress_percent=0,
            error_message=reason,
            completed_at=None if retryable else datetime.now(UTC),
        )
        .execution_options(synchronize_session=False)
    ).rowcount


def _folder(token):
    if not isinstance(token, str) or uuid.UUID(hex=token).hex != token:
        raise ValueError("Invalid worker identifier")
    return Path(tempfile.gettempdir()).resolve() / ("repocooked-job-" + token)


def _cleanup(token):
    folder = _folder(token)
    if os.name == "nt":
        for scratch in folder.parent.glob("sg-" + token[-16:] + "-????????"):
            if (
                scratch.is_dir()
                and not scratch.is_symlink()
                and scratch.resolve() == scratch
            ):
                shutil.rmtree(scratch, ignore_errors=True)
    if folder.is_symlink() or folder.resolve() != folder:
        return
    if folder.is_dir():
        try:
            shutil.rmtree(folder)
        except OSError:
            log.warning("Could not remove local worker scratch directory")


@contextmanager
def workspace(token):
    folder = _folder(token)
    mode = 0o750 if os.getenv("RC_ANALYZER_IPC") == "1" and os.name != "nt" else 0o700
    folder.mkdir(mode=mode)
    if mode == 0o750:
        os.chmod(folder, 0o750)
    context = scan_workspace.set(folder)
    try:
        yield
    finally:
        scan_workspace.reset(context)
        _cleanup(token)


def run(sid, execute):
    with SessionLocal.begin() as db:
        opts = claim(db, sid, time.time())
    if not opts:
        return
    stop = threading.Event()
    key = (sid, opts["_lease"])
    with _lock:
        _active[key] = (
            stop,
            time.monotonic() + get_settings().scan_total_timeout_seconds,
        )
    try:
        with workspace(opts["_lease"]), SessionLocal() as db:
            db.info["lease"] = (*key, stop)
            execute(
                sid,
                db_session=db,
                **{
                    k: opts[k]
                    for k in ("sample_name", "enable_ai", "selected_analyzers")
                    if k in opts
                },
            )
            # A normal return must have committed either a terminal state or a retry.
            db.execute(
                update(Scan)
                .where(*_owned(*key))
                .values(
                    status="failed",
                    completed_at=datetime.now(UTC),
                    progress_stage="Worker returned no result",
                    error_message="Scan did not commit a result.",
                )
                .execution_options(synchronize_session=False)
            )
            db.commit()
    except LostClaim:
        return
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
    ) as exc:
        log.error("Local job interrupted (%s)", type(exc).__name__)
    finally:
        with _lock:
            _active.pop(key, None)
        # A crash before committing a terminal state leaves an owned row.
        with SessionLocal.begin() as db:
            if db.scalar(select(Scan.id).where(*_owned(sid, opts["_lease"]))):
                retry(db, sid, opts, time.time(), "Local worker interrupted.")
            if opts.get("archive_key") and db.scalar(
                select(Scan.status).where(Scan.id == sid)
            ) not in ("queued", "running"):
                uploads.remove(opts["archive_key"])


def cancel(db, scan):
    sid = scan.id
    changed = db.execute(
        update(Scan)
        .where(Scan.id == sid, Scan.status.in_(["queued", "running"]))
        .values(
            status="cancelled",
            progress_stage="Cancelled",
            completed_at=datetime.now(UTC),
            error_message=None,
        )
        .execution_options(synchronize_session=False)
    ).rowcount
    db.commit()
    if changed:
        uploads.remove((scan.job_options or {}).get("archive_key"))
        with _lock:
            for (job, _), (stop, _) in _active.items():
                if job == sid:
                    stop.set()
    return bool(changed)


def reconcile():
    now = time.time()
    expired = []
    with _lock:
        workers = dict(_active)
    with SessionLocal.begin() as db:
        own = Scan.repository.has(Repository.account_id == "local")
        rows = db.execute(
            select(Scan.id, Scan.job_options, Scan.started_at).where(
                own, Scan.status == "running"
            )
        ).all()
        for sid, opts, started in rows:
            token = opts.get("_lease")
            if opts.get("github_id"):
                continue
            worker = workers.get((sid, token))
            if worker:
                stop, deadline = worker
                if time.monotonic() >= deadline:
                    stop.set()
                    db.execute(
                        update(Scan)
                        .where(*_owned(sid, token))
                        .values(
                            status="failed",
                            progress_stage="Timeout",
                            completed_at=datetime.now(UTC),
                            error_message="Overall analysis budget exceeded.",
                        )
                    )
                elif (
                    opts["_expires"] < now + 25
                    and not db.execute(
                        update(Scan)
                        .where(*_owned(sid, token))
                        .values(job_options=dict(opts, _expires=now + 45))
                    ).rowcount
                ):
                    stop.set()
            elif token and opts.get("_expires", 0) <= now:
                if retry(db, sid, opts, now, "Worker lease expired.", stale=True):
                    expired.append(token)
            elif not token and (
                not started
                or started.replace(tzinfo=UTC).timestamp()
                + get_settings().scan_total_timeout_seconds
                < now
            ):
                db.execute(
                    update(Scan)
                    .where(
                        Scan.id == sid,
                        Scan.status == "running",
                        Scan.started_at == started,
                    )
                    .values(
                        status="queued", progress_stage="Recovering interrupted job"
                    )
                )
        queued = db.execute(
            select(Scan.id, Scan.job_options)
            .where(own, Scan.status == "queued")
            .order_by(Scan.created_at)
            .limit(get_settings().global_queue_limit)
        ).all()
    for token in expired:
        _cleanup(token)
    return [
        sid
        for sid, opts in queued
        if "sample_name" in opts
        and not opts.get("github_id")
        and opts.get("_ready", 0) <= now
    ]


async def recover(routes):
    pending = {}

    async def dispatch(job):
        try:
            await routes.local_scan(job)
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
        ) as exc:
            log.warning("Job dispatch postponed (%s)", type(exc).__name__)
        finally:
            pending.pop(job, None)

    while True:
        try:
            for sid in await asyncio.to_thread(reconcile):
                if sid in pending or not routes._slots.acquire(blocking=False):
                    continue
                pending[sid] = asyncio.create_task(dispatch(sid))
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
        ) as exc:
            log.warning("Recovery postponed (%s)", type(exc).__name__)
        await asyncio.sleep(3)

"""Single queue coordinator. No repository files or analyzer processes here."""
from datetime import UTC, datetime, timedelta
import os
import signal
import socket
import time
from sqlalchemy import select, text, delete
from app.core.database import SessionLocal, engine
from app.core.config import get_settings
from app.models.entities import Scan, Finding
from app.schemas.api import ScanDetailResponse, FindingResponse
from app.sandbox import SOCKET, FIELDS, MAX_RESULT, send, receive


def save_result(db, scan, result, cfg):
    detail = ScanDetailResponse.model_validate(result["scan"])
    rows = result["rows"]
    if (detail.status not in {"completed", "failed"} or not isinstance(rows, list)
            or len(rows) != detail.total_findings or len(rows) > 10000):
        raise ValueError("Invalid result")
    values = detail.model_dump()
    for field in FIELDS:
        setattr(scan, field, values[field])
    scan.repository.languages = detail.detected_languages
    scan.repository.default_branch = str(result["default_branch"])[:120]
    generated = explained = 0
    for i, raw in enumerate(rows):
        item = FindingResponse.model_validate(raw).model_dump(
            exclude={"id", "scan_id", "created_at", "ai_explanation", "source_type"})
        finding = Finding(scan_id=scan.id, **item)
        if scan.job_options.get("enable_ai") and i < cfg.ai_max_auto_explain_findings:
            from app.ai.reasoning_engine import generate_finding_explanation
            finding.ai_explanation = generate_finding_explanation(item, settings=cfg).model_dump()
            generated += int(finding.ai_explanation["is_ai_generated"])
            explained += 1
        db.add(finding)
    scan.ml_summary = dict(detail.ml_summary, ai_explanations_generated=generated,
                           local_explanations_generated=explained-generated,
                           ai_provider_effective=cfg.effective_ai_provider)
    scan.progress_percent = 100
    scan.completed_at = scan.repository.last_scan_at = datetime.now(UTC)
    scan.duration_seconds = (scan.completed_at - scan.started_at).total_seconds()
    db.commit()


def fail(scan):
    scan.status = "failed"
    scan.error_message = "Isolated job interrupted, invalid or exceeded limits."
    scan.completed_at = datetime.now(UTC)
    scan.progress_stage = "Failed"


def process(listener, sid, job, cfg):
    deadline = time.monotonic() + cfg.scan_total_timeout_seconds
    listener.settimeout(75)
    with listener.accept()[0] as client:
        client.settimeout(10)
        send(client, job, 8192)
        result = receive(client, MAX_RESULT, deadline)
    with SessionLocal() as db:
        scan = db.get(Scan, sid)
        if scan and scan.status == "running":
            save_result(db, scan, result, cfg)


def main():
    signal.signal(signal.SIGALRM, lambda *_: os._exit(124))
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    cfg = get_settings()
    if cfg.app_env != "production" or engine.dialect.name != "postgresql":
        raise RuntimeError("Production PostgreSQL required")
    with engine.connect() as lock, socket.socket(socket.AF_UNIX) as listener:
        if not lock.scalar(text("SELECT pg_try_advisory_lock(782420)")):
            raise RuntimeError("Worker already active")
        lock.commit()
        if os.path.exists(SOCKET):
            os.unlink(SOCKET)
        listener.bind(SOCKET)
        os.chmod(SOCKET, 0o600)
        listener.listen(1)
        with SessionLocal.begin() as db:
            for scan in db.scalars(select(Scan).where(Scan.status == "running")):
                fail(scan)
        cleanup = 0
        while True:
            lock.execute(text("SELECT 1"))
            lock.commit()
            with SessionLocal.begin() as db:
                if time.monotonic() >= cleanup:
                    db.execute(delete(Scan).where(Scan.status.in_(["completed", "failed"]),
                               Scan.created_at < datetime.now(UTC)-timedelta(days=cfg.data_retention_days)))
                    cleanup = time.monotonic() + 600
                scan = db.scalar(select(Scan).where(Scan.status == "queued")
                                 .order_by(Scan.created_at).limit(1).with_for_update(skip_locked=True))
                if scan:
                    sid = scan.id
                    job = {"url": scan.repository.url, "branch": scan.branch,
                           "tools": scan.job_options.get("selected_analyzers")}
                    scan.status = "running"
                    scan.started_at = datetime.now(UTC)
                    scan.progress_stage = "Running isolated analysis"
                    scan.progress_percent = 10
            if not scan:
                time.sleep(2)
                continue
            signal.alarm(cfg.scan_total_timeout_seconds + 180)
            try:
                process(listener, sid, job, cfg)
            except Exception as exc:
                print("Isolated scan failed", type(exc).__name__, flush=True)
                with SessionLocal.begin() as db:
                    scan = db.get(Scan, sid)
                    if scan and scan.status == "running":
                        fail(scan)
            finally:
                signal.alarm(0)


if __name__ == "__main__":
    main()

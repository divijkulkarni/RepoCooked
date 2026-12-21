"""Single production worker; PostgreSQL is the durable queue."""
import os, signal, subprocess, sys, time
from datetime import UTC, datetime, timedelta
from sqlalchemy import select, text, delete
from app.core.database import SessionLocal, engine
from app.core.config import get_settings
from app.models.entities import Scan

def main():
    cfg=get_settings()
    if cfg.app_env!='production': raise RuntimeError('Production worker only')
    with engine.connect() as lock:
        if not lock.scalar(text('SELECT pg_try_advisory_lock(782420)')): raise RuntimeError('Worker already active')
        lock.commit()
        with SessionLocal() as db:
            for scan in db.scalars(select(Scan).where(Scan.status=='running')):
                scan.status='failed'; scan.error_message='Worker interrupted.'; scan.completed_at=datetime.now(UTC)
            db.commit()
        while True:
            with SessionLocal() as db:
                db.execute(delete(Scan).where(Scan.status.in_(['completed','failed']),Scan.created_at < datetime.now(UTC)-timedelta(days=cfg.data_retention_days)))
                scan=db.scalar(select(Scan).where(Scan.status=='queued').order_by(Scan.created_at).limit(1).with_for_update(skip_locked=True))
                if scan:
                    sid=scan.id; scan.status='running'; db.commit()
                else: sid=None; db.commit()
            if not sid: time.sleep(2); continue
            proc=subprocess.Popen([sys.executable,'-m','app.worker',sid],start_new_session=True)
            timed_out=False
            try: proc.wait(timeout=cfg.scan_total_timeout_seconds)
            except subprocess.TimeoutExpired:
                timed_out=True
                os.killpg(proc.pid,signal.SIGKILL); proc.wait()
            with SessionLocal() as db:
                scan=db.get(Scan,sid)
                if scan and scan.status=='running':
                    scan.status='failed'; scan.error_message='Worker failed or exceeded deadline.'; scan.completed_at=datetime.now(UTC); db.commit()
            if timed_out:
                # Exit container to terminate analyzer process groups and clear tmpfs.
                return

if __name__=='__main__':
    if len(sys.argv)==2:
        from app.services.scan_service import execute_scan_job
        with SessionLocal() as db:
            options=db.get(Scan,sys.argv[1]).job_options
        execute_scan_job(sys.argv[1],**options)
    else: main()

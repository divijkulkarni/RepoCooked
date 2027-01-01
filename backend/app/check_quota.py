"""Run inside the backend. Synthetic rows live only in a disposable PostgreSQL schema."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

from fastapi import BackgroundTasks, HTTPException
from sqlalchemy import create_engine, func, select, text, update
from sqlalchemy.orm import Session

from app.api.routes import create_scan
from app.core.config import get_settings
from app.core.database import Base, engine
from app.core.production import _identity
from app.models.entities import Repository, Scan
from app.schemas.api import CreateScanRequest


def verify(test):
    def submit(n, who, barrier=None):
        token = _identity.set(f"github:{who}")
        try:
            with Session(test) as db:
                db.connection()
                if barrier:
                    barrier.wait(timeout=10)
                try:
                    create_scan(
                        CreateScanRequest(url=f"https://github.com/example/check{n}"),
                        None,
                        BackgroundTasks(),
                        db,
                    )
                    return "accepted"
                except HTTPException as exc:
                    return (exc.status_code, exc.detail)
        finally:
            _identity.reset(token)

    def race(accounts):
        gate = Barrier(len(accounts))
        with ThreadPoolExecutor(len(accounts)) as pool:
            futures = [
                pool.submit(submit, n + 10, user, gate)
                for n, user in enumerate(accounts)
            ]
            return [f.result(timeout=20) for f in futures]

    def expect(outcomes, status, reason):
        rejected = [x for x in outcomes if x != "accepted"]
        if len(rejected) != len(outcomes) - 1 or any(
            code != status or reason not in msg for code, msg in rejected
        ):
            raise RuntimeError(f"Quota mismatch: {outcomes}")

    expect(race([1] * 6), 429, "active scan")
    with test.begin() as conn:
        conn.execute(update(Scan).values(status="completed"))
    for i in range(3):
        if submit(i, 1) != "accepted":
            raise RuntimeError("Fixture insert failed")
        with test.begin() as conn:
            conn.execute(update(Scan).values(status="completed"))
    expect(race([1] * 6), 429, "Daily scan quota")
    with Session(test) as db:
        if db.scalar(select(func.count(Scan.id))) != 5:
            raise RuntimeError("Unexpected scan count")
        repo = Repository(
            name="queue",
            owner="example",
            account_id="github:2",
            url="https://github.com/example/queue",
        )
        db.add(repo)
        db.flush()
        db.add_all(Scan(repository_id=repo.id, status="queued") for _ in range(18))
        db.commit()
    expect(race([3, 4, 5, 6]), 503, "queue full")


def main():
    cfg = get_settings()
    if (
        engine.dialect.name != "postgresql"
        or cfg.app_env != "production"
        or cfg.daily_scan_limit != 5
        or cfg.global_queue_limit != 20
    ):
        raise RuntimeError(
            "Requires candidate PostgreSQL and default production quotas"
        )
    schema = "rc_test_" + uuid4().hex
    test = create_engine(
        engine.url, connect_args={"options": "-csearch_path=" + schema}
    )
    with engine.begin() as conn:
        conn.execute(text("CREATE SCHEMA " + schema))
    try:
        with test.begin() as conn:
            if conn.scalar(text("SELECT current_schema()")) != schema:
                raise RuntimeError("Test schema mismatch")
            Base.metadata.create_all(conn)
        verify(test)
    finally:
        test.dispose()
        with engine.begin() as conn:
            conn.execute(text("DROP SCHEMA " + schema + " CASCADE"))
    print("PASS: concurrent active, rolling daily and global queue limits")


if __name__ == "__main__":
    main()

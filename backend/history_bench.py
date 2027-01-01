"""Isolated ASGI benchmark using real ORM history rows and a temporary SQLite file."""

import os
import statistics
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(
        DATABASE_URL="sqlite:///" + Path(tmp, "bench.db").as_posix(),
        APP_ENV="test",
        AI_PROVIDER="deterministic",
    )
    sys.path.insert(0, str(Path(__file__).parent / "tests"))
    from asgi_client import TestClient
    from sqlalchemy import insert

    from app.core.database import SessionLocal, engine
    from app.main import app
    from app.models.entities import Repository, Scan

    with TestClient(app) as client:
        for start, stop in [(0, 3), (3, 5000)]:
            with SessionLocal.begin() as db:
                for i in range(0 if not start else 1, 1 if not start else 25):
                    db.add(
                        Repository(
                            id=str(i), name=str(i), owner="fixture", url=f"sample://{i}"
                        )
                    )
                db.flush()
                db.execute(
                    insert(Scan),
                    [
                        {
                            "repository_id": str(i % 25 if i >= 3 else 0),
                            "created_at": datetime.now(UTC) + timedelta(seconds=i),
                            "status": "completed",
                            "total_findings": 1,
                            "analyzer_statuses": [
                                {"name": "ruff", "status": "completed"}
                            ],
                            "intelligence_summary": {"padding": "a" * 4096},
                        }
                        for i in range(start, stop)
                    ],
                )
            times = []
            for _ in range(32):
                t = time.perf_counter()
                result = client.get("/api/dashboard/summary").json()
                times.append((time.perf_counter() - t) * 1000)
                assert result["total_scans"] == stop and result["total_findings"] == (
                    1 if stop == 3 else 25
                )
            print(
                stop,
                "cold ms",
                round(times[0], 3),
                "median ms",
                round(statistics.median(times[2:]), 3),
                "p95 ms",
                round(sorted(times[2:])[28], 3),
                flush=True,
            )
    engine.dispose()

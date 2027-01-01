"""Local CLI and SQLite benchmark. Uses a fresh temporary DB and bundled sample only."""

import os
import statistics
import sys
import tempfile
import time
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(
        DATABASE_URL="sqlite:///" + Path(tmp, "bench.db").as_posix(),
        ALLOW_LOCAL_SAMPLES="true",
        AI_PROVIDER="deterministic",
        APP_ENV="test",
        SAMPLES_DIR=str(Path(__file__).resolve().parent.parent / "sample-repositories"),
    )
    sys.path.insert(0, str(Path(__file__).resolve().parent / "tests"))
    from asgi_client import TestClient

    from app.core.database import engine
    from app.main import app

    with TestClient(app) as client:
        times = []
        for _ in range(3):
            start = time.perf_counter()
            job = client.post(
                "/api/scans",
                json={
                    "sample_name": "vuln-python-app",
                    "selected_analyzers": ["bandit", "ruff"],
                },
            ).json()
            data = client.get("/api/scans/" + job["id"]).json()
            times.append(time.perf_counter() - start)
            assert (
                data["status"] == "completed"
                and sum(a["status"] == "completed" for a in data["analyzer_statuses"])
                == 2
            )
            print(
                data["total_findings"],
                data["ml_summary"]["deduplication"],
                times[-1],
                flush=True,
            )
        latency = []
        for _ in range(15):
            start = time.perf_counter()
            assert client.get("/api/dashboard/summary").json()["completed_scans"] == 3
            latency.append(time.perf_counter() - start)
        print(
            "median scan and dashboard seconds",
            statistics.median(times),
            statistics.median(latency),
        )
    engine.dispose()

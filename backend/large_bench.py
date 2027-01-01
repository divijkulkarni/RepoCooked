"""Run only in a temporary SQLite database using generated, inert source text."""

import os
import sys
import tempfile
from pathlib import Path

count = int(os.environ.get("BENCH_FILES", "6000"))
if not 1 <= count <= 20000:
    raise ValueError("BENCH_FILES must be between 1 and 20000")
with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(
        DATABASE_URL="sqlite:///" + Path(tmp, "bench.db").as_posix(),
        ALLOW_LOCAL_SAMPLES="true",
        AI_PROVIDER="deterministic",
        APP_ENV="test",
        MAX_FILES=str(count),
        MAX_PARSED_FILES="1000",
        SAMPLES_DIR=tmp,
    )
    sys.path.insert(0, str(Path(__file__).resolve().parent / "tests"))
    from asgi_client import TestClient, completed_scan

    from app.core.database import engine
    from app.main import app

    root = Path(tmp, "capacity")
    root.mkdir()
    for i in range(count):
        (root / f"example{i}.py").write_text(
            f"def calculate{i}(value): return value + 1" + chr(10)
        )
    import time
    from concurrent.futures import ThreadPoolExecutor

    with TestClient(app) as client:
        job = client.post(
            "/api/scans",
            json={"sample_name": "capacity", "selected_analyzers": ["ruff"]},
        ).json()
        data = completed_scan(client, job["id"])
        assert data["status"] == "completed" and data["files_scanned"] == count, (
            data.get("error_message")
        )

        def verify_ruff(row):
            tool = next(a for a in row["analyzer_statuses"] if a["name"] == "ruff")
            assert tool["status"] == "completed", tool
            print(
                "Ruff",
                tool["version"],
                tool["status"],
                row["intelligence_summary"]["incremental"]["tools"],
            )

        verify_ruff(data)
        summary = data["intelligence_summary"]
        print(
            "Imported, parsed, skipped, findings, seconds",
            data["files_scanned"],
            summary["ast_summary"]["files_parsed"],
            summary["skipped_files"],
            data["total_findings"],
            data["duration_seconds"],
        )

        def scan(index):
            return client.post(
                "/api/scans",
                json={
                    "sample_name": "capacity",
                    "selected_analyzers": ["ruff"],
                    "scan_mode": os.getenv("BENCH_MODE", "auto"),
                },
            ).json()["id"]

        t = time.perf_counter()
        with ThreadPoolExecutor(2) as pool:
            ids = list(pool.map(scan, range(2)))
        scans = [completed_scan(client, i) for i in ids]
        print(
            "pair",
            os.getenv("BENCH_MODE", "auto"),
            round(time.perf_counter() - t, 3),
            [(i["status"], i["files_scanned"]) for i in scans],
            flush=True,
        )
        for row in scans:
            verify_ruff(row)
        assert all(
            i["status"] == "completed" and i["files_scanned"] == count for i in scans
        )
    engine.dispose()

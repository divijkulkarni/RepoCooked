"""Run only in a temporary SQLite database using generated, inert source text."""

import os
import sys
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(
        DATABASE_URL="sqlite:///" + Path(tmp, "bench.db").as_posix(),
        ALLOW_LOCAL_SAMPLES="true",
        AI_PROVIDER="deterministic",
        APP_ENV="test",
        MAX_FILES="3000",
        MAX_PARSED_FILES="1000",
        SAMPLES_DIR=tmp,
    )
    sys.path.insert(0, str(Path(__file__).resolve().parent / "tests"))
    from asgi_client import TestClient

    from app.core.database import engine
    from app.main import app

    root = Path(tmp, "capacity")
    root.mkdir()
    for i in range(3000):
        (root / f"example{i}.py").write_text(
            f"def calculate{i}(value): return value + 1" + chr(10)
        )
    with TestClient(app) as client:
        job = client.post(
            "/api/scans",
            json={"sample_name": "capacity", "selected_analyzers": ["ruff"]},
        ).json()
        data = client.get("/api/scans/" + job["id"]).json()
        assert data["status"] == "completed" and data["files_scanned"] == 3000, (
            data.get("error_message")
        )
        summary = data["intelligence_summary"]
        print(
            "Imported, parsed, skipped, findings, seconds",
            data["files_scanned"],
            summary["ast_summary"]["files_parsed"],
            summary["skipped_files"],
            data["total_findings"],
            data["duration_seconds"],
        )
    engine.dispose()

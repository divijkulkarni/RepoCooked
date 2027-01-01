"""Compare complete and verify runs. --online checks public fixture coordinates."""

import json
import os
import sys
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp, "parity")
    root.mkdir()
    (root / "keep.py").write_text("assert True\n")
    (root / "change.py").write_text("assert True\n")
    (root / "Dockerfile").write_text("FROM python:latest\n")
    tools = ["bandit", "ruff", "semgrep", "gitleaks", "build-policy"]
    if "--online" in sys.argv:
        tools += ["npm-audit", "pip-audit"]
        (root / "requirements.txt").write_text("requests==2.31.0\n")
        pkg = {
            "name": "example",
            "version": "1.0.0",
            "dependencies": {"lodash": "4.17.21"},
        }
        (root / "package.json").write_text(json.dumps(pkg))
        (root / "package-lock.json").write_text(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "": pkg,
                        "node_modules/lodash": {"version": "4.17.21"},
                    },
                }
            )
        )
    os.environ.update(
        APP_ENV="test",
        DATABASE_URL="sqlite:///" + Path(tmp, "test.db").as_posix(),
        ALLOW_LOCAL_SAMPLES="true",
        SAMPLES_DIR=tmp,
        AI_PROVIDER="deterministic",
        LOCK_ADVISORIES="false",
    )
    sys.path.insert(0, str(Path(__file__).resolve().parent / "tests"))
    from asgi_client import TestClient

    from app.core.database import engine
    from app.main import app

    with TestClient(app) as c:

        def scan(mode):
            job = c.post(
                "/api/scans",
                json={
                    "sample_name": "parity",
                    "selected_analyzers": tools,
                    "scan_mode": mode,
                },
            ).json()
            row = c.get("/api/scans/" + job["id"]).json()
            info = row["intelligence_summary"]["incremental"]["tools"]
            states = {
                t["name"]: t["status"]
                for t in row["analyzer_statuses"]
                if t["name"] in tools
            }
            found = c.get("/api/findings/" + job["id"]).json()["findings"]
            print(mode, states, info, len(found), flush=True)
            for tool in row["analyzer_statuses"]:
                if tool["name"] in tools and tool["status"] != "completed":
                    print(tool["message"], flush=True)
            return states, info, sorted(f["fingerprint"] for f in found)

        first = scan("full")
        same = scan("verify")
        (root / "change.py").write_text("value = 42\n")
        delta = scan("verify")
        full = scan("full")
        engine.dispose()
        assert first[2] == same[2] and delta[2] == full[2]
        assert all(
            x[0].get(name) == "completed"
            for x in [first, same, delta, full]
            for name in tools
        )
        assert {"ruff", "bandit"} <= set(delta[1])
        assert all(info["verified"] for x in (same, delta) for info in x[1].values())
    engine.dispose()

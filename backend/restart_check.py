"""Exercise crash recovery across two independent processes using a temporary DB."""

import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

here = Path(__file__).resolve().parent
if len(sys.argv) == 1:
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(
            os.environ,
            DATABASE_URL="sqlite:///" + Path(tmp, "restart.db").as_posix(),
            SAMPLES_DIR=str(here.parent / "sample-repositories"),
            ALLOW_LOCAL_SAMPLES="true",
            APP_ENV="test",
            AI_PROVIDER="deterministic",
            TMP=tmp,
            TEMP=tmp,
            TMPDIR=tmp,
            LOCAL_RETRIES="2",
        )
        for step in ("seed", "restart"):
            subprocess.run(
                [sys.executable, str(Path(__file__).resolve()), step],
                env=env,
                check=True,
                timeout=75,
            )
    sys.exit()
if Path(tempfile.gettempdir(), "restart.db").as_posix() != os.environ[
    "DATABASE_URL"
].removeprefix("sqlite:///"):
    raise RuntimeError("Use the check without arguments")
sys.path.insert(0, str(here / "tests"))
from asgi_client import TestClient
from sqlalchemy import select

from app.core.database import SessionLocal, init_db
from app.main import app
from app.models.entities import Repository, Scan
from app.services import local_jobs

if sys.argv[1] == "seed":
    init_db()
    with SessionLocal.begin() as db:
        for _ in range(2):
            scan = Scan(
                repository=Repository(
                    name="restart",
                    url="sample://" + str(uuid.uuid4()),
                    owner="test",
                    source_type="sample",
                ),
                job_options={
                    "sample_name": "vuln-python-app",
                    "selected_analyzers": ["ruff"],
                },
            )
            db.add(scan)
            db.flush()
        opts = local_jobs.claim(db, scan.id, time.time() - 60)
        local_jobs._folder(opts["_lease"]).mkdir()
    os._exit(0)
with TestClient(app):
    for _ in range(240):
        with SessionLocal() as db:
            rows = list(db.scalars(select(Scan)))
            if len(rows) == 2 and all(
                r.status == "completed" and r.total_findings for r in rows
            ):
                break
        time.sleep(0.2)
    assert len(rows) == 2 and all(
        r.status == "completed" and r.total_findings for r in rows
    )
    attempts = sorted(r.job_options["_attempt"] for r in rows)
    assert attempts == [1, 2]
    time.sleep(0.3)
    assert not list(Path(tempfile.gettempdir()).glob("repocooked-job-*"))
    print("Both scans completed, attempts", attempts, "no scratch directories left")

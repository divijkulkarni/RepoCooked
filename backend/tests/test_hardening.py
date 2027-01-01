import socket
import time
from datetime import UTC, datetime

import pytest
from asgi_client import TestClient
from fastapi import FastAPI
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app import egress, sandbox, worker
from app.core import production
from app.core.config import Settings
from app.core.database import Base
from app.models.entities import Repository, Scan


def test_rate(monkeypatch):
    cfg = Settings(
        app_env="production",
        public_origin="https://localhost",
        github_client_id="test",
        github_client_secret="fake",
        session_secret="x" * 64,
        allow_local_samples=False,
        database_url="postgresql://db/test",
    )
    monkeypatch.setattr(production, "get_settings", lambda: cfg)
    monkeypatch.setenv("RC_CADDY", "1")
    Base.metadata.create_all(production.SessionLocal.kw["bind"])
    app = FastAPI()
    production.install(app)
    with TestClient(app, follow_redirects=False) as client:
        for i in range(13):
            res = client.get(
                "/api/auth/login",
                headers={
                    "X-RepoCooked-IP": f"2001:db8::{i}",
                    "X-Forwarded-For": f"192.0.2.{i}",
                },
            )
            assert res.status_code == (307 if i < 12 else 429)
        assert res.headers["retry-after"] == "60"
        assert (
            client.get(
                "/api/auth/login", headers={"X-RepoCooked-IP": "192.0.2.1"}
            ).status_code
            == 307
        )
        assert (
            client.get(
                "/api/auth/callback", params={"code": "x", "state": "☃"}
            ).status_code
            == 400
        )
        for i in range(31):
            res = client.post("/api/scans")
            assert res.status_code == (401 if i < 30 else 429)


def test_relay():
    assert egress.target(b"CONNECT api.github.com:443 HTTP/1.1") == "api.github.com"
    for dest in (
        "db:5432",
        "localhost:443",
        "pypi.org:80",
        "api.github.com.invalid:443",
    ):
        with pytest.raises(ValueError):
            egress.target(f"CONNECT {dest} HTTP/1.1".encode())


def test_frame():
    a, b = socket.socketpair()
    with a, b:
        sandbox.send(a, {"ok": True})
        assert sandbox.receive(b, 100, time.monotonic() + 1) == {"ok": True}
        a.sendall(b"\xff" * 4)
        with pytest.raises(ValueError):
            sandbox.receive(b, 100, time.monotonic() + 1)
        with pytest.raises(TimeoutError):
            sandbox.receive(b, 100, time.monotonic() - 1)


def test_roundtrip(monkeypatch):
    from sqlalchemy.orm import sessionmaker

    from app.core import database
    from app.engines.ingestion import ingest_local_sample
    from app.services import scan_service

    isolated = create_engine("sqlite:///:memory:")
    monkeypatch.setattr(database, "engine", isolated)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(isolated))
    monkeypatch.setattr(
        scan_service,
        "ingest_github_repository",
        lambda *a, **kw: ingest_local_sample(
            "vuln-python-app", settings=Settings(allow_local_samples=True)
        ),
    )
    result = sandbox.run_job(
        {"url": "https://github.com/example/check", "branch": None, "tools": ["bandit"]}
    )
    assert result["scan"]["files_scanned"] > 0
    import shutil

    if shutil.which("bandit"):
        assert result["scan"]["status"] == "completed" and result["rows"]
    result["scan"].update(
        id="foreign", repository_id="foreign", job_options={"enable_ai": False}
    )
    for row in result["rows"]:
        row.update(scan_id="foreign", ai_explanation={"provider": "fake"})
    trusted = create_engine("sqlite://")
    Base.metadata.create_all(trusted)
    with Session(trusted, expire_on_commit=False) as db:
        repo = Repository(
            name="test",
            owner="test",
            account_id="github:11",
            url="https://github.com/example/check",
        )
        scan = Scan(
            repository=repo,
            started_at=datetime.now(UTC),
            job_options={"enable_ai": True},
        )
        db.add(scan)
        db.flush()
        sid = scan.id
        worker.save_result(db, scan, result, Settings(ai_provider="deterministic"))
        assert scan.id == sid and scan.repository.account_id == "github:11"
        assert scan.job_options["enable_ai"]
        assert all(f.scan_id == sid for f in scan.findings)
        assert all(
            (f.ai_explanation or {}).get("provider") != "fake" for f in scan.findings
        )
        if result["rows"]:
            assert scan.findings[0].ai_explanation
        result["scan"]["status"] = "running"
        with pytest.raises(ValueError):
            worker.save_result(db, scan, result, Settings())

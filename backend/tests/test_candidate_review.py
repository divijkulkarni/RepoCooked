"""Production HTTP behavior using SQLite and local identity fixtures."""

import pytest
from asgi_client import TestClient
from fastapi import Response
from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from app.api import routes
from app.core import production
from app.core.config import Settings
from app.main import create_app

ORIGIN = "https://example.test"
URL = "https://github.com/example/review"


@pytest.fixture
def client(monkeypatch):
    cfg = Settings(
        app_env="production",
        public_origin=ORIGIN,
        github_client_id="fixture",
        github_client_secret="fixture",
        session_secret="a" * 64,
        database_url="postgresql+psycopg://localhost/fixture",
        allow_local_samples=False,
        github_token=None,
    )
    for module in (production, routes):
        monkeypatch.setattr(module, "get_settings", lambda: cfg)
    # PostgreSQL advisory locks are tested separately from HTTP behavior.
    monkeypatch.setattr(routes, "quota_lock", lambda db: None)
    with TestClient(create_app()) as test:
        yield test


def headers(uid):
    token = production.issue("github:" + uid, 60)
    return {"origin": ORIGIN, "cookie": "rc_session=" + token}


def test_revoke(client):
    h = headers("101")
    assert client.get("/api/scans").status_code == 401
    assert client.get("/api/scans", headers=h).status_code == 200
    assert (
        client.post(
            "/api/auth/logout", headers={**h, "origin": "https://other.test"}
        ).status_code
        == 403
    )
    assert client.post("/api/auth/logout", headers=h).status_code == 200
    assert client.get("/api/scans", headers=h).status_code == 401
    assert not client.get("/api/auth/me", headers=h).json()["authenticated"]


def test_state(client):
    token = production.issue("oauth", 60)
    assert production.resolve(token) is None
    assert production.resolve(token, consume=True, state=True) == "oauth"
    assert production.resolve(token, consume=True, state=True) is None
    assert production.resolve(production.issue("github:1", -1)) is None


def test_two_accounts_and_quota_rollback(client):
    a, b = headers("201"), headers("202")

    def submit(h, url):
        return client.post("/api/scans", headers=h, json={"url": url})

    first = submit(a, URL)
    assert first.status_code == 202, first.text
    sid = first.json()["id"]
    assert submit(a, URL + "-other").status_code == 429
    assert len(client.get("/api/repositories", headers=a).json()) == 1
    assert client.get("/api/scans", headers=b).json() == []
    for path in (
        "scans/{}",
        "reports/{}",
        "reports/{}/baseline",
        "findings/{}",
        "reports/{}?format=html",
    ):
        assert client.get("/api/" + path.format(sid), headers=b).status_code == 404
    assert submit(b, URL).status_code == 202
    assert len(client.get("/api/scans", headers=b).json()) == 1


def test_unknown_tool(client):
    response = client.post(
        "/api/scans",
        headers=headers("301"),
        json={"url": URL, "selected_analyzers": ["missing"]},
    )
    assert response.status_code == 400


def test_readiness(monkeypatch):
    class Offline:
        def execute(self, statement):
            raise SQLAlchemyError()

    monkeypatch.setattr(routes, "get_analyzer_availability", list)
    response = Response()
    assert routes.health_check(Offline(), response).status == "degraded"
    assert response.status_code == 503


def test_config():
    with pytest.raises(ValidationError):
        Settings(app_env="prodution")
    with pytest.raises(ValidationError):
        Settings(data_retention_days=0)


def test_callback_once(client, monkeypatch):
    from types import SimpleNamespace
    from urllib.parse import parse_qs, urlsplit

    class Provider:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def post(self, *args, **kwargs):
            return SimpleNamespace(
                is_success=True, json=lambda: {"access_token": "fixture"}
            )

        async def get(self, *args, **kwargs):
            return SimpleNamespace(is_success=True, json=lambda: {"id": 401})

    monkeypatch.setattr(production, "httpx", SimpleNamespace(AsyncClient=Provider))
    start = client.get("/api/auth/login", follow_redirects=False)
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    assert start.cookies["rc_state"] == state

    def callback():
        return client.get(
            "/api/auth/callback",
            params={"code": "example", "state": state},
            headers={"cookie": "rc_state=" + state},
            follow_redirects=False,
        )

    result = callback()
    assert result.status_code == 303
    assert production.resolve(result.cookies["rc_session"]) == "github:401"
    assert callback().status_code == 400


def test_report_exclusions():
    from types import SimpleNamespace

    from app.services.report_service import _coverage

    result = _coverage(
        SimpleNamespace(
            analyzer_statuses=[{"status": "completed"}],
            intelligence_summary={
                "skipped_files": 2,
                "skipped_reasons": {"oversized_file": 2},
            },
        )
    )
    assert result["completed"] == 1
    assert result["skipped_files"] == result["skipped_reasons"]["oversized_file"] == 2


def test_private_queue_and_feedback_ownership(client, monkeypatch):
    from unittest.mock import Mock

    from app import worker
    from app.core.database import SessionLocal
    from app.models.entities import Finding, Scan
    from app.services import github_app

    a, b = headers("901"), headers("902")
    sha = "c" * 40
    broker = Mock()
    monkeypatch.setattr(worker, "cache", lambda: broker)
    monkeypatch.setattr(github_app, "prepare", lambda *_: (sha, 99, "ephemeral"))
    response = client.post(
        "/api/scans",
        headers=a,
        json={"url": URL, "github_app": True, "pull_request": 6},
    )
    assert response.status_code == 202
    sid = response.json()["id"]
    broker.set.assert_called_once_with("access:" + sid, "ephemeral", ex=3000)
    with SessionLocal() as db:
        scan = db.get(Scan, sid)
        assert scan.branch == sha and scan.job_options["pr"] == 6
        assert "ephemeral" not in str(scan.job_options)
        f = Finding(
            scan_id=sid,
            fingerprint="p",
            rule_id="example",
            title="Title",
            severity="high",
            analyzer="fixture",
            confidence="high",
            file_path="example.py",
        )
        db.add(f)
        db.commit()
        path = "/api/finding/" + f.id
    assert client.get(path, headers=a).json()["pull_request"] == 6
    assert (
        client.post(path + "/feedback?label=actionable", headers=b).status_code == 404
    )
    assert client.post(path + "/comment", headers=b).status_code == 404

from types import SimpleNamespace

from app.core import production


def test_signed_session(monkeypatch):
    monkeypatch.setattr(
        production, "get_settings", lambda: SimpleNamespace(session_secret="x" * 64)
    )
    token = production.sign("github:123", 60)
    assert production.verify(token) == "github:123"
    assert production.verify(token + "x") is None
    assert production.verify(production.sign("github:123", -1)) is None
    assert production.verify(None) is None


def test_account_context():
    assert production.account() == "local"
    token = production._identity.set("github:42")
    try:
        assert production.account() == "github:42"
    finally:
        production._identity.reset(token)
    assert production.account() == "local"


def auth_client(monkeypatch, tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    engine = create_engine("sqlite:///" + (tmp_path / "auth.db").as_posix())
    production.AuthRecord.__table__.create(engine)
    monkeypatch.setattr(production, "SessionLocal", sessionmaker(engine))
    monkeypatch.delenv("RC_CADDY", raising=False)
    cfg = SimpleNamespace(
        app_env="production",
        public_origin="https://localhost:18444",
        session_secret="s" * 64,
        github_client_id="test",
        github_client_secret="test",
        allow_local_samples=False,
        github_token=None,
        database_dialect="postgresql",
    )
    monkeypatch.setattr(production, "get_settings", lambda: cfg)
    app = FastAPI()
    production.install(app)
    return TestClient(app, base_url=cfg.public_origin, follow_redirects=False), engine


def test_consent_denied_consumes_state(monkeypatch, tmp_path):
    from urllib.parse import parse_qs, urlsplit

    client, engine = auth_client(monkeypatch, tmp_path)
    try:
        with client:
            login = client.get("/api/auth/login")
            query = parse_qs(urlsplit(login.headers["location"]).query)
            assert query["redirect_uri"] == [
                "https://localhost:18444/api/auth/callback"
            ]
            state = query["state"][0]
            path = "/api/auth/callback"
            assert (
                client.get(
                    path, params={"state": "wrong", "error": "access_denied"}
                ).status_code
                == 400
            )
            response = client.get(
                path, params={"state": state, "error": "access_denied"}
            )
            assert response.status_code == 403
            assert "rc_state" not in client.cookies
            assert production.resolve(state, state=True) is None
            assert client.get("/api/auth/me").json() == {"authenticated": False}
    finally:
        engine.dispose()


def test_provider_unavailable_fails_closed(monkeypatch, tmp_path):
    client, engine = auth_client(monkeypatch, tmp_path)

    async def timeout(*args, **kwargs):
        raise production.httpx.ReadTimeout("upstream")

    monkeypatch.setattr(production.httpx.AsyncClient, "post", timeout)
    try:
        with client:
            client.get("/api/auth/login")
            state = client.cookies["rc_state"]
            resp = client.get(
                "/api/auth/callback", params={"state": state, "code": "invalid"}
            )
            assert resp.status_code == 502
            assert "upstream" not in resp.text
            assert "rc_session" not in client.cookies
            assert production.resolve(state, state=True) is None
    finally:
        engine.dispose()

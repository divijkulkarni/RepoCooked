import io
import zipfile
from types import SimpleNamespace as NS
from unittest.mock import Mock, patch

import httpx
import pytest
from asgi_client import TestClient
from fastapi import HTTPException

from app.core.config import Settings
from app.core.database import SessionLocal
from app.engines import ingestion
from app.main import app
from app.ml.feedback import load_model
from app.models.entities import Finding, Repository, Scan, Triage
from app.services import github_app as gh
from app.worker import run


def test_triage_roundtrip_and_ranking():
    with TestClient(app) as client, SessionLocal() as db:
        repo = Repository(
            name="review", owner="fixture", url="https://github.com/example/triage"
        )
        scan = Scan(repository=repo, status="completed")
        db.add(scan)
        db.flush()
        for i in range(20):
            f = Finding(
                scan_id=scan.id,
                fingerprint=str(i),
                title="Example",
                rule_id="important" if i % 2 else "noise",
                analyzer="fixture",
                severity="medium",
                confidence="medium",
                file_path="file.py",
                risk_score=0.5,
            )
            db.add(f)
            db.flush()
            if i < 19:
                db.add(Triage(finding_id=f.id, actionable=bool(i % 2)))
        db.commit()
        sid = scan.id
        path = f"/api/finding/{f.id}/feedback?label="
        assert not load_model(db, "local").is_trained
        assert client.post(path + "actionable").json()["actionable"] is True
        assert load_model(db, "github:999").count == 0
        data = client.get("/api/findings/" + sid).json()
        assert data["feedback_active"] and data["feedback_count"] == 20
        rows = data["findings"]
        assert rows[0]["rule_id"] == "important"
        assert rows[0]["priority"] > rows[-1]["priority"]
        assert all(r["risk_score"] == 0.5 for r in rows)
        assert client.post(path + "false_positive").json()["actionable"] is False
        assert client.post(path + "clear").json()["actionable"] is None
        assert not client.get("/api/findings/" + sid).json()["feedback_active"]
        assert "future_integrations" not in client.get("/api/settings/status").json()


def test_app_grant_and_review(monkeypatch):
    cfg = NS(
        app_env="production",
        github_app_id="1",
        github_app_key_file="unused",
        session_secret="s" * 40,
    )
    repo = NS(owner="example", name="fixture")
    req = NS(
        cookies={
            "rc_session": "session",
            "rc_github": gh.vault(cfg, "session").encrypt(b"user").decode(),
        }
    )
    sha = "a" * 40
    pull = {
        "state": "open",
        "head": {"sha": sha, "repo": {"id": 123}},
        "base": {"repo": {"id": 123}},
    }
    mock = Mock(
        side_effect=[
            {"id": 123, "permissions": {"pull": True}},
            pull,
            {"id": 42},
            {"token": "grant"},
            pull,
            {"html_url": "https://github.com/example/fixture/pull/1"},
        ]
    )
    monkeypatch.setattr(gh, "api", mock)
    with (
        patch.object(gh.Path, "read_bytes", return_value=b"fixture"),
        patch.object(gh.jwt, "encode", return_value="signed"),
    ):
        assert gh.prepare(cfg, req, repo, None, 1) == (sha, 123, "grant")
    assert mock.call_args.args[2] == {
        "permissions": {"contents": "read"},
        "repository_ids": [123],
    }
    scan = NS(
        repository=repo,
        status="completed",
        commit_sha=sha,
        job_options={"pr": 1, "github_id": 123},
    )
    item = NS(
        scan=scan,
        is_secret=False,
        file_path="a.py",
        start_line=8,
        severity="high",
        rule_id="B101",
    )
    assert gh.comment(cfg, req, item)["url"].endswith("/1")
    token, path, data = mock.call_args.args
    assert (
        token == "user"
        and path.endswith("/pulls/1/comments")
        and data["line"] == 8
        and data["side"] == "RIGHT"
    )
    item.is_secret = True
    with pytest.raises(HTTPException):
        gh.comment(cfg, req, item)
    item.is_secret = False
    mock.side_effect = [pull]
    scan.commit_sha = "b" * 40
    with pytest.raises(HTTPException) as err:
        gh.comment(cfg, req, item)
    assert err.value.status_code == 409
    req.cookies["rc_session"] = "different"
    with pytest.raises(HTTPException):
        gh.user_token(cfg, req)


def test_installation_download():
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("fixture-project-aaaaaaa/test.py", "print(1)")
    replies = [
        httpx.Response(200, json={"private": True, "default_branch": "main"}),
        httpx.Response(200, content=archive.getvalue()),
    ]
    with (
        patch.object(ingestion.httpx, "Client"),
        patch.object(ingestion, "_follow_safe_get", side_effect=replies) as get,
    ):
        result = ingestion.ingest_github_repository(
            "https://github.com/fixture/project",
            "a" * 40,
            Settings(github_token="fixture-token"),
            installation=True,
        )
        try:
            assert get.call_args.args[3]["Authorization"] == "Bearer fixture-token"
            assert result.commit_sha == "aaaaaaa"
        finally:
            ingestion.cleanup_ingested(result)


def test_duplicate_task_ignored():
    with SessionLocal.begin() as db:
        scan = Scan(
            repository=Repository(name="done", owner="fixture", url="sample://done"),
            status="completed",
        )
        db.add(scan)
        db.flush()
        sid = scan.id
    with patch("app.worker.subprocess.Popen") as spawn:
        run(sid)
        spawn.assert_not_called()

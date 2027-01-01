import json
from unittest.mock import patch

import httpx
import pytest
from asgi_client import TestClient

from app.ai.reasoning_engine import generate_finding_explanation as explain
from app.core.config import Settings
from app.core.security import redact_secrets, scrub_subprocess_env
from app.main import app

fake = "test-only-local-placeholder"
cfg = Settings(ai_provider="groq", groq_api_key=fake)
f = {
    "title": "Example",
    "description": "private-desc",
    "analyzer": "ruff",
    "rule_id": "F401",
    "file_path": "private-file",
    "code_snippet": "private-code",
    "evidence": "private-evidence",
    "start_line": 1,
}
body = {"first": "usage", "second": "tests"}


def test_metadata():
    with patch("app.ai.reasoning_engine.httpx.Client") as client:
        send = client.return_value.__enter__.return_value.post
        send.return_value = httpx.Response(
            200,
            request=httpx.Request("POST", "https://api.groq.com"),
            json={"choices": [{"message": {"content": json.dumps(body)}}]},
        )
        result = explain(f, settings=cfg)
        assert result.is_ai_generated and result.provider.startswith("groq")
        payload = send.call_args.kwargs["json"]
        assert "private-" not in str(payload) and fake not in str(payload)
        assert (
            send.call_args.args[0] == "https://api.groq.com/openai/v1/chat/completions"
        )
        assert payload["response_format"]["json_schema"]["strict"]
        assert "maxLength" not in str(payload)
        assert send.call_args.kwargs["headers"]["Authorization"] == "Bearer " + fake


@pytest.mark.parametrize("status", [401, 429, 500, 200])
def test_fallback(status):
    with patch("app.ai.reasoning_engine.httpx.Client") as client:
        client.return_value.__enter__.return_value.post.return_value = httpx.Response(
            status, request=httpx.Request("POST", "https://api.groq.com"), json={}
        )
        result = explain(f, settings=cfg)
        assert not result.is_ai_generated
        if status != 200:
            assert str(status) in str(result.warnings)


def test_secret():
    with patch("app.ai.reasoning_engine.httpx.Client") as client:
        assert not explain(dict(f, is_secret=True), settings=cfg).is_ai_generated
        assert not explain(
            f, settings=Settings(ai_provider="groq", groq_api_key="")
        ).is_ai_generated
        client.assert_not_called()


def test_key(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", fake)
    assert fake not in repr(cfg) and "GROQ_API_KEY" not in scrub_subprocess_env()
    assert "REDACTED" in redact_secrets("gsk_" + "z" * 25)


def test_status():
    with patch("app.api.routes.get_settings", return_value=cfg), TestClient(app) as c:
        r = c.get("/api/settings/status")
        assert r.json()["effective_ai_provider"] == "groq (openai/gpt-oss-20b)"
        assert fake not in r.text

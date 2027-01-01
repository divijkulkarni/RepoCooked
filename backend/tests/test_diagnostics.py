import json
from unittest.mock import patch

import pytest
from asgi_client import TestClient

from app.core.security import SubprocessOutcome
from app.engines.analyzers.bandit_adapter import BanditAdapter
from app.engines.analyzers.semgrep_adapter import SemgrepAdapter
from app.main import app


def run(tool, root, payload, code=0):
    out = SubprocessOutcome(code, json.dumps(payload), "private stderr")
    with (
        patch.object(tool, "executable", return_value="fake"),
        patch.object(tool, "get_version", return_value="1"),
        patch(type(tool).__module__ + ".run_safe_subprocess", return_value=out),
    ):
        return tool.run(root, {})


def test_bandit_partial(tmp_path):
    bad = str(tmp_path / "broken.py")
    data = {
        "metrics": {"_totals": {}, bad: {}, "valid.py": {}},
        "results": [],
        "errors": [
            {"reason": "syntax error while parsing AST from file", "filename": bad}
        ],
    }
    result = run(BanditAdapter(), tmp_path, data)
    assert result.status == "partial" and "broken.py" in result.message
    del data["metrics"]["valid.py"]
    assert run(BanditAdapter(), tmp_path, data).status == "failed"


def test_real_bandit(tmp_path):
    tool = BanditAdapter()
    if not tool.is_available():
        pytest.skip("Bandit unavailable")
    (tmp_path / "ok.py").write_text("x = 1")
    (tmp_path / "broken.py").write_text("def incomplete(")
    result = tool.run(tmp_path, {})
    assert result.status == "partial" and "broken.py" in result.message


@pytest.mark.parametrize(
    "code,kind,expected",
    [
        (0, "PartialParsing", "partial"),
        (2, "ParseError", "failed"),
        (0, "InvalidRule", "failed"),
        (0, "Unknown", "failed"),
    ],
)
def test_semgrep_output(tmp_path, code, kind, expected):
    payload = {
        "results": [
            {
                "check_id": "codeguard.js.demo",
                "path": "ok.js",
                "start": {"line": 1},
                "end": {"line": 1},
            }
        ],
        "errors": [
            {
                "path": str(tmp_path / "bad.js"),
                "type": kind,
                "start": {"line": 13},
                "message": "private text",
            }
        ],
    }
    result = run(SemgrepAdapter(), tmp_path, payload, code)
    assert len(result.findings) == 1 and result.status == expected
    serialized = json.dumps(result.to_status_dict())
    assert "private" not in serialized and tmp_path.name not in serialized
    assert "bad.js:13" in result.message and result.diagnostics["exit_code"] == code


@pytest.mark.parametrize(
    "payload", [None, {}, {"results": None}, {"results": [], "errors": "private text"}]
)
def test_invalid(tmp_path, payload):
    assert run(SemgrepAdapter(), tmp_path, payload).status == "failed"


def test_partial_only_report(tmp_path):
    result = run(
        SemgrepAdapter(),
        tmp_path,
        {
            "results": [],
            "paths": {"scanned": ["ok.js"]},
            "errors": [{"path": "bad.js", "type": "ParseError"}],
        },
    )
    with TestClient(app) as c, patch.object(SemgrepAdapter, "run", return_value=result):
        key = c.post(
            "/api/scans",
            json={"sample_name": "vuln-node-app", "selected_analyzers": ["semgrep"]},
        ).json()["id"]
        detail = c.get("/api/scans/" + key).json()
        assert "partial" in detail["progress_stage"]
        row = next(r for r in detail["analyzer_statuses"] if r["name"] == "semgrep")
        assert (
            row["status"] == "partial"
            and row["diagnostics"]["issues"][0]["file"] == "bad.js"
        )
        report = c.get("/api/reports/" + key).json()["scan"]
        assert (
            report["coverage"]["state"] == "partial"
            and report["coverage"]["completed"] == 0
        )
        assert "bad.js" in c.get("/api/reports/" + key + "?format=html").text

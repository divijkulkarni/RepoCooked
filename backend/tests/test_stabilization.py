import json
from unittest.mock import patch

import pytest
from asgi_client import TestClient

from app.ai.reasoning_engine import _build_user_prompt
from app.core.display import coverage
from app.core.security import SubprocessOutcome
from app.engines.analyzers import get_all_adapters
from app.engines.analyzers.bandit_adapter import BanditAdapter
from app.engines.analyzers.semgrep_adapter import parse_semgrep_json
from app.intelligence.origins import classify, inspect_origins
from app.main import app


@pytest.mark.parametrize(
    "name",
    [
        "static/materialize.js",
        "js/MATERIALIZE.MIN.JS",
        "Materialize-1.0.0.min.css",
        "public/materialize-css.js",
    ],
)
def test_vendor_name(name):
    assert classify(name)[0] == "third_party"


def test_banner_and_application(tmp_path):
    assert classify("app.js", "/*! Materialize v1.0.0 */")[0] == "third_party"
    assert (
        classify("src/materialize-order.js", "import 'materialize'")[0] == "application"
    )
    assert classify("src/chart.js")[0] == "application"
    (tmp_path / "app.py").write_text("print(1)")
    (tmp_path / "materialize.js").write_text("var x = 0;\n" * 200)
    _, ast, metrics, _, groups = inspect_origins(tmp_path, ["materialize.js", "app.py"])
    assert groups["application"]["languages"]["primary_language"] == "Python"
    assert groups["third_party"]["languages"]["primary_language"] == "JavaScript"
    assert ast["total_non_empty_loc"] == 1
    assert [m["file_path"] for m in metrics] == ["app.py"]


@pytest.mark.parametrize(
    "prefix",
    [
        "C:\\Users\\Example\\rules\\",
        "C:.Users.Example.rules.",
        "/home/Example/config/",
        "home.Example.config.",
    ],
)
def test_semgrep_normalization(tmp_path, prefix):
    name = "codeguard.js.fixture"

    def parse(rule):
        raw = {
            "results": [
                {
                    "check_id": rule,
                    "path": "a.js",
                    "start": {"line": 1},
                    "end": {"line": 1},
                }
            ]
        }
        return parse_semgrep_json(json.dumps(raw), tmp_path)[0]

    f = parse(prefix + name)
    assert f.rule_id == name and f.fingerprint == parse(name).fingerprint
    assert "Example" not in f.remediation
    prompt = _build_user_prompt({"analyzer": "semgrep", "rule_id": prefix + name})
    assert json.loads(prompt)["rule_id"] == name and "Example" not in prompt


def test_applicability_before_installation(tmp_path):
    for tool in get_all_adapters():
        with patch.object(tool, "executable", return_value=None):
            row = tool.run(tmp_path, {"by_language": {}})
            assert row.status == (
                "unavailable" if tool.name == "gitleaks" else "not_applicable"
            )


def test_safe_version():
    with (
        patch.object(BanditAdapter, "executable", return_value="example"),
        patch(
            "app.engines.analyzers.base.run_safe_subprocess",
            return_value=SubprocessOutcome(
                returncode=0,
                stdout="bandit 1.9.4\npython.exe C:/Users/Example",
                stderr="",
            ),
        ),
    ):
        assert BanditAdapter().get_version() == "1.9.4"


@pytest.mark.parametrize("missing", ["timeout", "failed", "unavailable"])
def test_coverage(missing):
    rows = [{"status": s} for s in ("completed", "skipped", "not_applicable")]
    assert coverage(rows)["state"] == "complete"
    assert coverage(rows)["applicable"] == 1
    assert coverage(rows + [{"status": missing}])["state"] == "partial"
    assert coverage(rows[1:])["state"] == "no results"


def test_end_to_end_selection_and_reports():
    from app.engines.analyzers.base import AnalyzerResult

    fake = AnalyzerResult("semgrep", "Semgrep", ["JavaScript"], "completed")
    with (
        TestClient(app) as client,
        patch(
            "app.engines.analyzers.semgrep_adapter.SemgrepAdapter.run",
            return_value=fake,
        ),
    ):
        r = client.post(
            "/api/scans",
            json={
                "sample_name": "vuln-node-app",
                "selected_analyzers": ["semgrep", "ruff"],
            },
        )
        key = r.json()["id"]
        scan = client.get("/api/scans/" + key).json()
        assert scan["progress_stage"] == "Completed"
        report = client.get("/api/reports/" + key).json()["scan"]
        assert report["coverage"] == {
            "completed": 1,
            "applicable": 1,
            "reported": 7,
            "skipped": 5,
            "not_applicable": 1,
            "state": "complete",
        }
        assert (
            "1 of 1 applicable checks"
            in client.get("/api/reports/" + key + "?format=html").text
        )


@pytest.mark.parametrize(
    "output,expected",
    [
        (
            r"C:\Users\Example\CodeGuard-AI-0.3.1\.venv\Scripts\bandit.exe 1.9.4",
            "1.9.4",
        ),
        (
            r"python.exe C:\Users\Example\CodeGuard-AI-0.3.1\.venv\Scripts\bandit.exe",
            "Version unavailable",
        ),
        ("bandit 1.9.4\n  python version = 3.14.0", "1.9.4"),
    ],
)
def test_do_not_report_project_version(output, expected):
    with (
        patch.object(BanditAdapter, "executable", return_value="example"),
        patch(
            "app.engines.analyzers.base.run_safe_subprocess",
            return_value=SubprocessOutcome(returncode=0, stdout=output, stderr=""),
        ),
    ):
        assert BanditAdapter().get_version() == expected

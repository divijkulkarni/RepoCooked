"""Offline regressions for the local desktop build. No remote repo or provider required."""

import io
import json
import zipfile
from datetime import UTC
from unittest.mock import MagicMock, patch

import httpx
import pytest
from asgi_client import TestClient

from app.core.config import Settings
from app.core.security import SecurityValidationError, validate_github_repo_url
from app.engines import ingestion
from app.engines.analyzers import base
from app.engines.normalizer import NormalizedFinding
from app.main import app
from app.models.entities import Finding, Repository, Scan
from app.services.report_service import build_html_report, build_json_report

URL = "https://github.com/example/offline"


@pytest.fixture(autouse=True)
def offline_clients(monkeypatch):
    # Redirect fixtures never open sockets or instantiate ambient proxy transports.
    from types import SimpleNamespace

    monkeypatch.setattr(
        ingestion, "httpx", SimpleNamespace(Client=MagicMock(), Timeout=httpx.Timeout)
    )


@pytest.mark.parametrize(
    "default,requested,expected",
    [
        ("main", None, "main"),
        ("master", None, "master"),
        ("release/v2", "", "release/v2"),
        ("master", "custom", "custom"),
    ],
)
def test_branch_selection_and_cleanup(default, requested, expected):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("example-offline-abcdef0/README.md", "Fixture")
    replies = [
        httpx.Response(200, json={"default_branch": default, "private": False}),
        httpx.Response(200, content=archive.getvalue()),
    ]
    with patch.object(ingestion, "_follow_safe_get", side_effect=replies) as get:
        result = ingestion.ingest_github_repository(URL, branch=requested)
    try:
        assert result.branch == expected and result.default_branch == default
        assert get.call_args.args[1].endswith("/zipball/" + expected)
    finally:
        ingestion.cleanup_ingested(result)
    assert not result.root_dir.exists()


@pytest.mark.parametrize(
    "code,body,reason",
    [
        (200, {}, "default branch"),
        (200, {"default_branch": 33}, "default branch"),
        (200, [], "metadata"),
        (404, {}, "not found"),
        (429, {}, "limit"),
        (403, {}, "denied"),
    ],
)
def test_metadata_errors(code, body, reason):
    with (
        patch.object(
            ingestion, "_follow_safe_get", return_value=httpx.Response(code, json=body)
        ),
        pytest.raises(SecurityValidationError, match=reason),
    ):
        ingestion.fetch_github_metadata(validate_github_repo_url(URL), Settings())


def test_private_repo_stops_before_archive():
    with patch.object(
        ingestion,
        "_follow_safe_get",
        return_value=httpx.Response(200, json={"private": True}),
    ) as get:
        with pytest.raises(SecurityValidationError, match="Private"):
            ingestion.ingest_github_repository(URL)
        assert get.call_count == 1


def test_explicit_missing_branch():
    with (
        patch.object(
            ingestion,
            "_follow_safe_get",
            side_effect=[
                httpx.Response(200, json={"default_branch": "release"}),
                httpx.Response(404),
            ],
        ),
        pytest.raises(SecurityValidationError, match="missing"),
    ):
        ingestion.ingest_github_repository(URL, branch="missing")


def test_authorization_not_forwarded_to_other_host():
    hosts = {"api.github.com", "codeload.github.com"}
    with (
        patch.object(ingestion, "validate_outbound_url") as validate,
        MagicMock() as client,
        patch.object(
            client,
            "get",
            side_effect=[
                httpx.Response(
                    302, headers={"Location": "https://codeload.github.com/archive"}
                ),
                httpx.Response(200),
            ],
        ) as get,
    ):
        ingestion._follow_safe_get(
            client, "https://api.github.com/fixture", hosts, {"Authorization": "test"}
        )
        assert "Authorization" not in get.call_args.kwargs["headers"]
        assert validate.call_count == 2


@pytest.mark.parametrize("name", ["ruff", "pip-audit", "bandit"])
def test_windows_user_scripts(tmp_path, monkeypatch, name):
    shim = tmp_path / (name + ".exe")
    shim.touch()
    monkeypatch.setattr(base.sys, "platform", "win32")
    monkeypatch.setattr(
        base.sys, "executable", str(tmp_path / "elsewhere" / "python.exe")
    )
    monkeypatch.setattr(base.shutil, "which", lambda _: None)
    monkeypatch.setattr(base.site, "ENABLE_USER_SITE", True)
    monkeypatch.setattr(
        base.sysconfig, "get_path", lambda *args, **kwargs: str(tmp_path)
    )
    assert base.resolve_cli_executable(name) == str(shim)
    monkeypatch.setattr(base.site, "ENABLE_USER_SITE", False)
    assert base.resolve_cli_executable(name) is None


def test_route_does_not_supply_placeholder_branch():
    with TestClient(app) as client, patch("app.api.routes.execute_scan_job"):
        first = client.post("/api/scans", json={"url": URL}).json()
        assert first["branch"] is None
        repeat = client.post(
            "/api/scans", json={"repository_id": first["repository_id"]}
        ).json()
        assert repeat["branch"] is None
        hinted = client.post(
            "/api/scans", json={"url": URL + "/tree/release/v1"}
        ).json()
        assert hinted["branch"] == "release/v1"
        override = client.post(
            "/api/scans", json={"url": URL + "/tree/test", "branch": "chosen"}
        ).json()
        assert override["branch"] == "chosen"
        assert (
            client.post("/api/scans", json={"url": URL, "sample_name": "a"}).status_code
            == 400
        )
        assert (
            client.post(
                "/api/scans", json={"url": URL, "selected_analyzers": []}
            ).status_code
            == 400
        )


class Fixture:
    name = "fixture"
    display_name = "Example"
    target_languages = ("Python",)

    def run(self, *args, **kwargs):
        item = NormalizedFinding(
            rule_id="demo",
            title="Illustration",
            description="For tests only",
            file_path="app.py",
            start_line=1,
            end_line=1,
            severity="low",
            confidence="high",
            analyzer="fixture",
            category="quality",
            remediation="Review the documentation.",
        ).finalize()
        return base.AnalyzerResult(
            "fixture", "Example", ["Python"], "completed", findings=[item]
        )


@pytest.mark.parametrize("enabled", [True, False])
def test_tool_coverage_from_api_to_export(enabled):
    with (
        TestClient(app) as client,
        patch(
            "app.services.scan_service.get_all_adapters",
            return_value=[Fixture()] if enabled else [],
        ),
    ):
        queued = client.post(
            "/api/scans", json={"sample_name": "vuln-python-app", "enable_ai": True}
        )
        assert queued.status_code == 202
        key = queued.json()["id"]
        result = client.get("/api/scans/" + key).json()
        if not enabled:
            assert (
                result["status"] == "failed"
                and "No analyzer" in result["error_message"]
            )
            return
        assert result["status"] == "completed", result.get("error_message")
        report = client.get("/api/reports/" + key).json()
        assert report["scan"]["coverage"]["completed"] == 1
        assert report["scan"]["source_groups"]["application"]["findings"] == 1
        assert report["findings"][0]["origin"] == "application"
        assert report["findings"][0]["ai_assessment"]["is_ai_generated"] is False
        assert (
            client.get("/api/findings/" + key + "?search=Illustration").json()[
                "filtered_total"
            ]
            == 1
        )
        assert "Illustration" in client.get("/api/reports/" + key + "?format=html").text
        assert (
            client.get("/api/dashboard/summary").json()["repository_health"][0][
                "completed_tools"
            ]
            == 1
        )


def test_nested_report_redaction():
    secret = "CODEGUARD_SYNTH_SECRET_fixture_abcdef"
    repo = Repository(name="demo", owner="local")
    scan = Scan(
        id="test",
        overall_risk_score=0.2,
        detected_languages={},
        analyzer_statuses=[],
        ml_summary={"nested": [secret]},
    )
    item = Finding(
        title="Demo",
        is_secret=True,
        description="Demo",
        risk_score=0.2,
        evidence="sensitive-value",
        code_snippet="sensitive-value",
        ai_explanation={"summary": secret},
        remediation=secret,
    )
    for data in (
        json.dumps(build_json_report(repo, scan, [item])),
        build_html_report(repo, scan, [item]),
    ):
        assert secret not in data and "sensitive-value" not in data
        assert "withheld" in data


def test_previous_report_uses_same_branch_and_ignores_failed_jobs():
    from datetime import datetime, timedelta

    from app.core.database import SessionLocal

    with TestClient(app) as client, SessionLocal() as db:
        repo = Repository(name="history", owner="fixture", url="sample://history")
        db.add(repo)
        db.flush()
        t = datetime.now(UTC)
        for index, (key, branch, status) in enumerate(
            [
                ("older", "release", "completed"),
                ("earlier", "release", "completed"),
                ("unrelated", "feature", "completed"),
                ("failure", "release", "failed"),
                ("latest", "release", "completed"),
            ]
        ):
            db.add(
                Scan(
                    id=key,
                    repository_id=repo.id,
                    branch=branch,
                    status=status,
                    created_at=t + timedelta(minutes=index),
                )
            )
        db.commit()
        result = client.get("/api/reports/latest/baseline")
        assert result.status_code == 200 and result.json()["scan"]["id"] == "earlier"
        assert result.headers["cache-control"] == "no-store"
        assert client.get("/api/reports/older/baseline").status_code == 404
        assert client.get("/api/reports/failure/baseline").status_code == 409


def test_desktop_routes(tmp_path):
    from app.desktop import desktop_app

    (tmp_path / "assets").mkdir()
    (tmp_path / "review").mkdir()
    (tmp_path / "review" / "index.html").write_text("review view")
    (tmp_path / "index.html").write_text("dashboard view")
    (tmp_path / "third-party-notices.txt").write_text("notices")
    with TestClient(desktop_app(tmp_path)) as client:
        for path in [
            "/",
            "/home",
            "/reports",
            "/dashboard",
            "/scans/test",
            "/settings",
            "/scanner",
            "/intelligence",
        ]:
            assert client.get(path).text == "dashboard view"
        assert client.get("/review/index.html").text == "review view"
        assert client.get("/third-party-notices.txt").text == "notices"
        assert (
            client.get(
                "/api/health", headers={"Origin": "http://127.0.0.1"}
            ).status_code
            == 200
        )
        for origin in ("null", "https://foreign.invalid", "http://127.0.0.1:5173"):
            assert (
                client.post(
                    "/api/scans", headers={"Origin": origin}, json={}
                ).status_code
                == 403
            )
        assert (
            client.get(
                "/api/scans", headers={"Sec-Fetch-Site": "cross-site"}
            ).status_code
            == 403
        )
        assert client.get("/api/repositories").status_code == 200
        assert client.get("/api/unknown").status_code == 404
        assert (
            client.get("/dashboard", headers={"Host": "other.example"}).status_code
            == 400
        )


def test_failed_version_does_not_report_ready():
    from app.core.security import SubprocessOutcome
    from app.engines.analyzers import get_analyzer_availability
    from app.engines.analyzers.bandit_adapter import BanditAdapter

    adapter = BanditAdapter()
    with (
        patch.object(adapter, "executable", return_value="example"),
        patch.object(
            base,
            "run_safe_subprocess",
            return_value=SubprocessOutcome(returncode=1, stdout="", stderr="failure"),
        ),
        patch("app.engines.analyzers.get_all_adapters", return_value=[adapter]),
    ):
        assert get_analyzer_availability()[0]["available"] is False


@pytest.mark.parametrize(
    "bad", ["https://github.com:bad/team/repo", "https://[bad/team/repo"]
)
def test_malformed_address_returns_400(bad):
    with TestClient(app) as client:
        assert client.post("/api/repos", json={"url": bad}).status_code == 400


@pytest.mark.parametrize(
    "error,expected",
    [
        (httpx.ConnectError("fixture"), "could not be reached"),
        (httpx.ReadTimeout("fixture"), "timed out"),
    ],
)
def test_transport_failure_is_actionable(error, expected, monkeypatch):
    from app.core.config import get_settings

    # Exercise terminal messages with retry disabled. Retry transitions have separate coverage.
    monkeypatch.setattr(get_settings(), "local_retries", 0)
    with (
        TestClient(app) as client,
        patch("app.services.scan_service.ingest_github_repository", side_effect=error),
    ):
        queued = client.post("/api/scans", json={"url": URL})
        result = client.get("/api/scans/" + queued.json()["id"]).json()
        assert result["status"] == "failed"
        assert expected in result["error_message"]

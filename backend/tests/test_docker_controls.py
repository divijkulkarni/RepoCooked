"""Contract tests for the local Compose isolation boundary."""

from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from app.core.security import scrub_subprocess_env
from app.engines.runner import snapshot
from app.services.incremental import Plan


def test_production_services_do_not_publish_data_ports():
    root = Path(__file__).resolve().parents[2]
    config = yaml.safe_load((root / "compose.production.yml").read_text())
    services = config["services"]
    assert config["networks"]["data"]["internal"]
    assert config["networks"]["tools"]["internal"]
    for name, service in services.items():
        assert service["read_only"]
        assert service["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in service["security_opt"]
        assert service["logging"]["options"]["max-file"] == "3"
        assert "docker.sock" not in str(service)
        assert name == "frontend" or not service.get("ports")
    runner = services["runner"]
    assert not runner.get("secrets")
    assert runner["networks"] == ["tools"]
    assert "snapshots:/snapshots:ro" in runner["volumes"]
    assert "ipc:/ipc:ro" in services["worker"]["volumes"]


def test_relay_never_forwards_ambient_credentials(monkeypatch):
    monkeypatch.setenv("RC_ADVISORY_RELAY", "1")
    monkeypatch.setenv("DATABASE_URL", "database-marker")
    monkeypatch.setenv("HTTPS_PROXY", "untrusted")
    env = scrub_subprocess_env()
    assert env["HTTPS_PROXY"] == "http://egress:3128"
    assert "DATABASE_URL" not in env


def test_reject_non_snapshot(tmp_path):
    with pytest.raises(ValueError):
        snapshot(tmp_path)


def test_worker_transport_failure_has_no_local_fallback(monkeypatch, tmp_path):
    monkeypatch.setenv("RC_ANALYZER_IPC", "1")

    def unavailable(*args):
        raise ConnectionError

    monkeypatch.setattr("app.engines.runner.analyze", unavailable)
    plan = Plan.__new__(Plan)
    plan.root = tmp_path
    plan.enabled = False
    plan.cfg = SimpleNamespace(app_env="production", sandbox_image="")
    adapter = SimpleNamespace(name="ruff", display_name="Ruff", target_languages=[])
    assert plan.run(adapter, {}, 5).status == "failed"


def test_public_origin_and_trusted_proxy_are_consistent():
    root = Path(__file__).resolve().parents[2]
    services = yaml.safe_load((root / "compose.production.yml").read_text())["services"]
    api = services["backend"]["environment"]
    web = services["frontend"]["environment"]
    origin = "${RC_PUBLIC_ORIGIN:-https://${PUBLIC_HOST:?required}}"
    assert (
        api["PUBLIC_ORIGIN"] == api["CORS_ORIGINS"] == web["RC_PUBLIC_ORIGIN"] == origin
    )
    assert api["RC_CADDY"] == "1"
    caddy = (root / "frontend/Caddyfile").read_text()
    assert "redir {$RC_PUBLIC_ORIGIN}{uri} 308" in caddy
    assert "header_up X-RepoCooked-IP {remote_host}" in caddy


def test_web_icon_is_local_and_portable_reader_stays_offline():
    root = Path(__file__).resolve().parents[2]
    public = root / "frontend/public"
    assert (public / "review/repocooked.svg").is_file()
    for path in (root / "frontend/index.html", public / "review/index.html"):
        assert 'href="/review/repocooked.svg"' in path.read_text(encoding="utf8")
    review = (public / "review/index.html").read_text(encoding="utf8")
    assert "default-src 'none'; img-src 'self';" in review
    standalone = (root / "RepoCooked-Review.html").read_text(encoding="utf8")
    assert "repocooked.svg" not in standalone
    assert "connect-src 'none'" in standalone
    assert "img-src 'self'" not in standalone

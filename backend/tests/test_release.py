"""End-to-end release checks on synthetic inputs and the bundled fixture."""

import json
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from asgi_client import TestClient

from app.core.config import get_settings
from app.core.security import SecurityValidationError
from app.engines.ingestion import ingest_local_sample
from app.intelligence.advisories import audit
from app.main import create_app
from app.services.interchange import identity


def test_ready_and_rate(monkeypatch):
    monkeypatch.setattr(get_settings(), "local_writes_per_minute", 1)
    with TestClient(create_app()) as c:
        r = c.get("/api/ready")
        assert r.json() == {"status": "ready"} and len(r.headers["x-request-id"]) == 32
        assert (
            c.post("/api/scans", json={"sample_name": "x" * 70000}).status_code == 413
        )
        assert c.post("/api/scans", json={}).status_code == 429


def test_suppression_reason():
    with TestClient(create_app()) as c:
        job = c.post(
            "/api/scans",
            json={"sample_name": "vuln-python-app", "selected_analyzers": ["ruff"]},
        ).json()
        url = "/api/findings/" + job["id"]
        item = c.get(url).json()["findings"][0]
        feedback = "/api/finding/" + item["id"] + "/feedback?label="
        assert c.post(feedback + "suppress", json={"reason": "  "}).status_code == 422
        assert (
            c.post(
                feedback + "suppress", json={"reason": "Known test fixture"}
            ).status_code
            == 200
        )
        row = next(r for r in c.get(url).json()["findings"] if r["id"] == item["id"])
        assert (
            row["actionable"] is False
            and row["suppression_reason"] == "Known test fixture"
        )
        assert c.post(feedback + "clear").json()["suppression_reason"] is None


def test_stable_identity():
    f = SimpleNamespace(
        file_path="A.py",
        analyzer="tool",
        rule_id="abc",
        title="title",
        is_secret=False,
        cwe_id=None,
        start_line=1,
    )
    before = identity(f)
    f.start_line = 3
    assert identity(f) == before
    f.file_path = "a.py"
    assert identity(f) != before


def test_linked_root(tmp_path):
    (tmp_path / "safe").mkdir()
    try:
        (tmp_path / "link").symlink_to(tmp_path / "safe", target_is_directory=True)
    except OSError:
        if sys.platform != "win32":
            raise
        import _winapi

        _winapi.CreateJunction(str(tmp_path / "safe"), str(tmp_path / "link"))
    with pytest.raises(SecurityValidationError):
        ingest_local_sample(
            "link", get_settings().model_copy(update={"samples_dir": tmp_path})
        )


def test_advisory_metadata():
    node = {
        "ecosystem": "npm",
        "name": "example",
        "version": "1",
        "lock": "package-lock.json",
    }

    def reply(req):
        return httpx.Response(
            200,
            json={"results": [{"vulns": [{"id": "TEST-1"}]}]}
            if req.method == "POST"
            else {
                "aliases": ["CVE-2025-12345", "ignored"],
                "severity": [{"score": "CVSS:3.1/AV:N/AC:L"}],
            },
        )

    result = audit(
        {"nodes": [node], "issues": {}},
        time.monotonic() + 3,
        threading.Event(),
        httpx.MockTransport(reply),
    )
    assert result.status == "completed" and node["advisories"][0]["cves"] == [
        "CVE-2025-12345"
    ]
    assert node["advisories"][0]["cvss"]


def test_cli_gate_and_comparison(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    path = root / "main.py"
    path.write_text("assert True\n")

    def run(*args, code=0):
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                str(Path(__file__).resolve().parents[1] / "repocooked.py"),
                *args,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=90,
        )
        assert proc.returncode == code, proc.stderr[-240:]
        return json.loads(proc.stdout)

    args = ["scan", str(root), "--format", "json", "--tool", "ruff", "--fail-on", "low"]
    old = run(*args, code=1)
    assert old["complete"] and old["findings"]
    path.write_text("value = 3\n")
    new = run(*args)
    left, right = tmp_path / "before.json", tmp_path / "after.json"
    left.write_text(json.dumps(old))
    right.write_text(json.dumps(new))
    assert run("compare", str(left), str(right))["resolved"]
    assert not run(*args, "--exclude", "main.py", code=2)["complete"]
    inventory_args = ("scan", str(root), "--format", "json", "--profile", "quantum")
    assert run(*inventory_args)["complete"]
    (root / "yarn.lock").write_text("unsupported lock format")
    partial = run(*inventory_args, code=2)
    assert not partial["complete"]
    assert partial["quantum"]["summary"]["dependency_coverage"] == "partial"

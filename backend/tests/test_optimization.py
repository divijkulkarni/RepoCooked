import json
import threading
import time
from types import SimpleNamespace

import httpx
import pytest

from app.engines.analyzers import npm_audit_adapter as npm
from app.intelligence import advisories as osv


def graph(n):
    return {
        "issues": [],
        "nodes": [
            {"name": f"pkg{i}", "version": "1.0.0", "ecosystem": "npm", "lock": "lock"}
            for i in range(n)
        ],
    }


@pytest.mark.parametrize("code", [429, 503, 0])
def test_unavailable_is_never_clean(code):
    def send(request):
        if not code:
            raise httpx.ConnectError("offline")
        return httpx.Response(code)

    g = graph(2)
    result = osv.audit(
        g, time.monotonic() + 30, threading.Event(), httpx.MockTransport(send)
    )
    assert result.status == "failed" and g["advisory_counts"]["checked"] == 0
    assert (str(code) if code else "unavailable") in result.message


def test_resume_with_validated_cache(monkeypatch):
    from collections import OrderedDict

    monkeypatch.setattr(osv, "_cache", OrderedDict())
    calls = []

    def fetch(client, path, until, queries):
        calls.append(len(queries))
        return {"results": [{} for _ in queries]}

    monkeypatch.setattr(osv, "_fetch", fetch)
    g = graph(2201)

    def run():
        return osv.audit(g, time.monotonic() + 30, threading.Event()).status

    assert run() == "partial" and sum(calls) == 2000
    assert run() == "completed" and sum(calls) == 2201
    assert g["advisory_counts"] == {"checked": 2201, "cached": 2000, "total": 2201}


@pytest.mark.parametrize(
    ("detail", "attempts"), [("E429", 1), ("ECONNRESET", 2), ("ENOTFOUND", 1)]
)
def test_npm_transient_budget(monkeypatch, tmp_path, detail, attempts):
    adapter = npm.NpmAuditAdapter()
    monkeypatch.setattr(adapter, "get_version", lambda: "1")
    monkeypatch.setattr(adapter, "executable", lambda: "npm")
    (tmp_path / "package-lock.json").write_text("{}")
    budgets = []

    def execute(cmd, cwd, timeout):
        from app.core.limits import sandbox_policy

        read_only_dirs, writable_dirs, allow_network = sandbox_policy.get()
        assert not writable_dirs
        assert allow_network is True and len(read_only_dirs) == 1
        assert str(read_only_dirs[0]) == str(cwd) and str(cwd) != str(tmp_path)
        budgets.append(timeout)
        assert "--ignore-scripts" in cmd
        return SimpleNamespace(
            stdout=json.dumps({"error": {"code": detail}}),
            stderr="private diagnostic",
            timed_out=False,
            error=None,
            returncode=1,
        )

    monkeypatch.setattr(npm, "run_safe_subprocess", execute)
    result = adapter.run(tmp_path, {}, 10)
    assert result.status == "failed" and len(budgets) == attempts
    assert max(budgets) <= 10 and "private" not in result.message
    assert ("429" if detail == "E429" else detail) in result.message


@pytest.mark.parametrize("text", ["{}", "[null]", "[1]", "[[]]"])
def test_gitleaks_malformed_entry(text, tmp_path):
    from app.engines.analyzers.gitleaks_adapter import parse_gitleaks_json

    with pytest.raises(ValueError):
        parse_gitleaks_json(text, tmp_path)


def test_separate_semgrep_launcher_version(tmp_path, monkeypatch):
    import base64
    import hashlib

    from app.engines.analyzers.base import AnalyzerAdapter
    from app.engines.analyzers.semgrep_adapter import SemgrepAdapter

    exe = tmp_path / "Scripts" / "semgrep.exe"
    exe.parent.mkdir()
    exe.write_bytes(b"fixture")
    (tmp_path / "pyvenv.cfg").touch()
    info = tmp_path / "Lib/site-packages/semgrep-1.2.3.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text("Name: semgrep\nVersion: 1.2.3\n")
    digest = (
        base64.urlsafe_b64encode(hashlib.sha256(b"fixture").digest())
        .decode()
        .rstrip("=")
    )
    (info / "RECORD").write_text(f"../../Scripts/semgrep.exe,sha256={digest},7\n")
    adapter = SemgrepAdapter()
    monkeypatch.setattr(adapter, "executable", lambda: str(exe))
    monkeypatch.setattr(AnalyzerAdapter, "get_version", lambda self: "fallback")
    assert adapter.get_version() == "1.2.3"
    exe.write_bytes(b"changed")
    assert adapter.get_version() == "fallback"
    (info / "RECORD").unlink()
    assert adapter.get_version() == "fallback"


@pytest.mark.parametrize(
    ("code", "stderr", "timed_out", "expected"),
    [
        (
            2,
            "fatal error: failed to reserve page summary memory",
            False,
            "memory reservation failed",
        ),
        (2, "runtime: cannot allocate memory", False, "memory reservation failed"),
        (2, "runtime/cgo: pthread_create failed", False, "thread creation failed"),
        (-9, "killed", False, "report missing"),
        (0, "", False, "report missing"),
        (-1, "", True, "timed out"),
    ],
)
def test_gitleaks_failure_does_not_trigger_legacy_retry(
    tmp_path, monkeypatch, code, stderr, timed_out, expected
):
    from app.core.security import SubprocessOutcome
    from app.engines.analyzers import gitleaks_adapter as gl

    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd[1])
        return SubprocessOutcome(code, "", stderr + " private-content", timed_out)

    adapter = gl.GitleaksAdapter()
    monkeypatch.setattr(adapter, "executable", lambda: "gitleaks")
    monkeypatch.setattr(adapter, "get_version", lambda: "8.30.1")
    monkeypatch.setattr(gl, "run_safe_subprocess", run)
    result = adapter.run(tmp_path, {}, timeout=14)
    assert calls == ["dir"]
    assert result.status == ("timeout" if timed_out else "failed")
    assert expected in result.message and "private-content" not in result.message
    if not timed_out:
        assert f"exit {code}," in result.message


def test_gitleaks_legacy_cli_only_on_unknown_command(tmp_path, monkeypatch):
    from pathlib import Path

    from app.core.security import SubprocessOutcome
    from app.engines.analyzers import gitleaks_adapter as gl

    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd[1])
        if cmd[1] == "dir":
            return SubprocessOutcome(1, "", 'unknown command "dir" for "gitleaks"')
        Path(cmd[cmd.index("--report-path") + 1]).write_text("[]")
        return SubprocessOutcome(0, "", "")

    adapter = gl.GitleaksAdapter()
    monkeypatch.setattr(adapter, "executable", lambda: "gitleaks")
    monkeypatch.setattr(adapter, "get_version", lambda: "8.18.0")
    monkeypatch.setattr(gl, "run_safe_subprocess", run)
    assert adapter.run(tmp_path, {}).status == "completed"
    assert calls == ["dir", "detect"]

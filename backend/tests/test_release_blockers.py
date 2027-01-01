import hashlib
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from app.intelligence.dependencies import extract_dependencies
from app.intelligence.lock_graph import lock_graph
from app.quantum.engine import _stream_large
from app.services.analyzer_slots import Slots, scheduled


def test_fifo_cancel_release():
    slots = Slots(1)
    order = []
    stops = [threading.Event() for _ in range(4)]
    end = time.monotonic() + 8

    def worker(i):
        with slots.claim(stops[i], end) as ok:
            if ok:
                order.append(i)
            return ok

    with ThreadPoolExecutor(4) as pool:
        jobs = []
        with slots.claim(threading.Event(), end):
            for i in range(4):
                jobs.append(pool.submit(worker, i))
                while len(slots.waiting) < i + 1:
                    assert time.monotonic() < end
                    time.sleep(0.005)
            stops[1].set()
            assert not jobs[1].result(timeout=2)
        assert [j.result() for j in jobs] == [True, False, True, True]
    assert order == [0, 2, 3] and slots.running == 0 and not slots.waiting


def test_slot_deadline_and_failure():
    slots = Slots(1)
    with (
        pytest.raises(RuntimeError),
        slots.claim(threading.Event(), time.monotonic() + 3),
    ):
        raise RuntimeError
    with slots.claim(threading.Event(), time.monotonic() - 1) as ok:
        assert not ok
    assert slots.running == 0 and not slots.waiting


@pytest.mark.parametrize(
    "tool,lane", [("semgrep", "heavy"), ("ruff", "light"), ("npm-audit", "network")]
)
def test_cancel_before_tool(tool, lane):
    from app.engines.analyzers.base import AnalyzerResult

    stop = threading.Event()
    stop.set()
    result = scheduled(
        tool,
        stop,
        time.monotonic() + 1,
        time.monotonic(),
        lambda: pytest.fail("executed"),
        lambda x: AnalyzerResult(tool, tool, [], "failed"),
    )
    assert (
        result.diagnostics["lane"] == lane and result.diagnostics["execution_ms"] == 0
    )


def test_workspace_alias_and_nested(tmp_path):
    packages = {
        "": {"dependencies": {"ws": "*"}},
        "node_modules/ws": {"link": True, "resolved": "packages/ws"},
        "packages/ws": {
            "name": "ws",
            "version": "1.0.0",
            "dependencies": {"alias": "npm:other@1"},
        },
        "packages/ws/node_modules/alias": {"name": "other", "version": "1.3.0"},
    }
    p = tmp_path / "package-lock.json"
    p.write_text(json.dumps({"packages": packages}))
    graph = lock_graph(tmp_path, [p.name])
    assert graph["coverage"] == "parsed"
    assert graph["nodes"][0]["workspace"]
    assert graph["nodes"][1]["alias"] == "alias"
    assert graph["nodes"][1]["name"] == "other"
    assert graph["edges"] == [[0, 1]]
    packages["node_modules/bad"] = {}
    p.write_text(json.dumps({"packages": packages}))
    graph = lock_graph(tmp_path, [p.name])
    assert graph["coverage"] == "partial" and len(graph["nodes"]) == 2


def test_unpinned_and_unsupported(tmp_path):
    p = tmp_path / "requirements.txt"
    p.write_text("a==1.0\nb>=4\n-c constraints.txt\n")
    g = extract_dependencies(tmp_path, [p.name])["graph"]
    assert g["coverage"] == "partial"
    assert g["issues"]["Unsupported requirement declaration"] == 1
    assert g["issues"]["Requirement without exact version"] == 1


def test_stream_offsets_and_digest(tmp_path):
    p = tmp_path / "test.conf"
    raw = (b"#" * 65535 + b"\r\nssl_protocols TLSv1.3;\n") * 5
    p.write_bytes(raw)
    _, rows, gap = _stream_large(
        p, len(raw), hashlib.sha256(raw).hexdigest(), lambda: None
    )
    assert gap is None and [x["line"] for x in rows] == [2, 4, 6, 8, 10]
    with pytest.raises(ValueError):
        _stream_large(p, len(raw), "wrong", lambda: None)


@pytest.mark.parametrize("token", [b"crypto", b"openssl", b"oqs"])
def test_stream_preserves_large_ast_boundary(tmp_path, token):
    p = tmp_path / "test.h"
    raw = b" " * 65535 + token + b" " * 250000
    p.write_bytes(raw)
    assert (
        _stream_large(p, len(raw), hashlib.sha256(raw).hexdigest(), lambda: None)
        is None
    )
    with pytest.raises(TimeoutError):
        _stream_large(p, len(raw), "", lambda: (_ for _ in ()).throw(TimeoutError()))
    p.unlink()


@pytest.mark.skipif(os.name != "nt", reason="Windows process cleanup")
def test_system_termination_path():
    from app.core.security import _taskkill_path

    path = Path(_taskkill_path())
    assert path.is_absolute() and path.is_file() and path.name == "taskkill.exe"


def test_reader_guard_under_optimization(tmp_path):
    import subprocess
    import sys

    script = Path(__file__).resolve().parents[2] / "build_reader.py"
    (tmp_path / "build_reader.py").write_bytes(script.read_bytes())
    folder = tmp_path / "frontend/public/review"
    folder.mkdir(parents=True)
    (folder / "index.html").write_text(
        "style-src 'self'; script-src 'self'; connect-src 'self'"
    )
    (folder / "style.css").touch()
    for content in ["fetch('file')", "</ScRiPt>"]:
        (folder / "review.js").write_text(content)
        result = subprocess.run(
            [sys.executable, "-I", "-O", str(tmp_path / "build_reader.py")],
            capture_output=True,
            check=False,
            timeout=15,
        )
        assert result.returncode and b"Unexpected network call" in result.stderr
        assert not (tmp_path / "RepoCooked-Review.html").exists()


def test_continuation_at_graph_cap(monkeypatch):
    from collections import OrderedDict

    from app.intelligence import advisories as osv

    monkeypatch.setattr(osv, "_cache", OrderedDict())

    def fetch(client, path, until, queries):
        return {"results": [{} for _ in queries]}

    monkeypatch.setattr(osv, "_fetch", fetch)
    graph = {
        "nodes": [
            {"name": f"pkg{i}", "version": "1.0", "ecosystem": "npm", "lock": "lock"}
            for i in range(5000)
        ],
        "issues": {},
    }
    for expected in (2000, 4000, 5000, 5000):
        result = osv.audit(graph, time.monotonic() + 25, threading.Event())
        assert graph["advisory_counts"]["checked"] == expected
        assert result.diagnostics["batch_requests"] <= 20
        assert result.status == ("completed" if expected == 5000 else "partial")
    assert result.diagnostics["batch_requests"] == 0


@pytest.mark.parametrize(
    "detail", [{}, {"id": "OTHER", "affected": [{}]}, {"affected": [None]}]
)
def test_incomplete_advisory_keeps_match(detail):
    import httpx

    from app.intelligence.advisories import audit

    graph = {
        "nodes": [
            {"name": "sample", "version": "1", "ecosystem": "npm", "lock": "lock"}
        ],
        "issues": {},
    }

    def reply(req):
        return httpx.Response(
            200,
            json={"results": [{"vulns": [{"id": "TEST-1"}]}]}
            if req.method == "POST"
            else detail,
        )

    result = audit(
        graph, time.monotonic() + 10, threading.Event(), httpx.MockTransport(reply)
    )
    assert result.status == "partial" and len(result.findings) == 1
    assert graph["nodes"][0]["advisories"][0]["fixes"] == []


def test_unverified_alias_not_sent_to_registry(tmp_path):
    from app.intelligence.advisories import audit

    p = tmp_path / "package-lock.json"
    p.write_text(
        json.dumps(
            {
                "packages": {
                    "": {"dependencies": {"a": "npm:b@1"}},
                    "node_modules/a": {"version": "1.0.0"},
                }
            }
        )
    )
    graph = lock_graph(tmp_path, [p.name])
    assert graph["coverage"] == "partial" and graph["nodes"][0]["unverified_alias"]
    assert (
        audit(graph, time.monotonic() + 1, threading.Event()).status == "not_applicable"
    )


def test_reader_matches_sources(tmp_path):
    import shutil
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[2]
    shutil.copy2(root / "build_reader.py", tmp_path)
    shutil.copytree(
        root / "frontend/public/review", tmp_path / "frontend/public/review"
    )
    subprocess.run(
        [sys.executable, "-I", "-O", str(tmp_path / "build_reader.py")],
        check=True,
        timeout=15,
    )
    assert (tmp_path / "RepoCooked-Review.html").read_text(encoding="utf-8") == (
        root / "RepoCooked-Review.html"
    ).read_text(encoding="utf-8")


@pytest.mark.skipif(os.name != "nt", reason="Windows npm shim")
def test_local_npm_shim(tmp_path, monkeypatch):
    from app.engines.analyzers.base import AnalyzerAdapter
    from app.engines.analyzers.npm_audit_adapter import NpmAuditAdapter

    root = tmp_path / "node_modules"
    shim = root / ".bin/npm.cmd"
    shim.parent.mkdir(parents=True)
    shim.write_bytes(rb'"%dp0%\..\npm\bin\npm-cli.js"')
    cli = root / "npm/bin/npm-cli.js"
    cli.parent.mkdir(parents=True)
    cli.touch()
    (root / "npm/package.json").write_text(
        json.dumps({"name": "npm", "version": "10.9.11"})
    )
    tool = NpmAuditAdapter()
    monkeypatch.setattr(tool, "executable", lambda: str(shim))
    monkeypatch.setattr(AnalyzerAdapter, "get_version", lambda self: "fallback")
    assert tool.get_version() == "10.9.11"
    shim.write_bytes(b"unrecognized")
    assert tool.get_version() == "fallback"

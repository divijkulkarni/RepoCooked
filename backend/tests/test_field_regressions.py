import json
import threading
import time
import zipfile
from types import SimpleNamespace as NS

import httpx
import pytest

from app.core.config import get_settings
from app.engines.analyzers import npm_audit_adapter as npm
from app.engines.analyzers import pip_audit_adapter as pip
from app.engines.exposure import context, exposure
from app.engines.ingestion import safe_extract_zip
from app.intelligence.advisories import audit
from app.quantum.discovery import discover
from app.quantum.knowledge import summarize


def test_exposure(tmp_path):
    def finding(path, secret=False, line=1):
        return NS(
            file_path=path,
            context_info={},
            risk_score=0.9,
            category="security",
            is_secret=secret,
            start_line=line,
            analyzer="example",
            rule_id="rule",
            severity="critical",
        )

    a = finding("app/service.py")
    b = finding("samples/vuln-training/service.py")
    c = finding("tests/test_app.py", True)
    d = finding(c.file_path, True, 2)
    (tmp_path / "tests").mkdir()
    (tmp_path / c.file_path).write_text('token="placeholder"\ntoken=runtime_secret\n')
    result = exposure([a, b, c, d], tmp_path)
    assert result["groups"][0]["count"] == 2
    assert [f.context_info["exposure"]["score"] for f in [a, b, c, d]] == [
        0.9,
        0.27,
        0.9,
        0.9,
    ]
    assert "placeholder" in c.context_info["exposure"]["review"]
    assert d.context_info["exposure"]["review"] == "credential review"
    assert context("tests/service.py")[2] == context("examples/main.py")[2] == 1
    assert b.severity == "critical" and b.risk_score == 0.9
    a.category = "quality"
    a.cwe_id = None
    assert exposure([a], tmp_path)["score"] is None


@pytest.mark.parametrize(
    "family,name,variant",
    [("SIG", "ml_dsa_" + v, "ML-DSA-" + v) for v in ("44", "65", "87")]
    + [("KEM", "ml_kem_" + v, "ML-KEM-" + v) for v in ("512", "768", "1024")]
    + [
        ("SIG", "slh_dsa_pure_" + h + "_" + v + s, "SLH-DSA-" + h.upper() + "-" + v + s)
        for h in ("sha2", "shake")
        for v in ("128", "192", "256")
        for s in "fs"
    ],
)
def test_selector(family, name, variant):
    source = f"void f(){{OQS_{family}_new(OQS_{family}_alg_{name});}}"
    rows, gap = discover("app.c", source.encode(), lambda: None)
    assert not gap and rows[0]["parameter"] == variant and rows[0]["kind"] == "call"


def test_bad_selector():
    for s in ["OQS_SIG_new(OQS_KEM_alg_ml_kem_768)", "oqs.Signature('ML-DSA-99')"]:
        assert discover("x.py", s.encode(), lambda: None)[0][0]["category"] == "unknown"


def test_header_budget(tmp_path):
    archive = tmp_path / "a.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("root/a.py", "pass")
        z.writestr("root/sig.h", "int x;")
    cfg = get_settings().model_copy(update={"max_files": 1})
    paths, _, n, reasons = safe_extract_zip(
        archive, tmp_path / "out", cfg, prioritize_headers=True
    )
    assert paths == ["sig.h"] and n == 1 and reasons == {"max_files_limit": 1}


def test_confidence():
    stats = {
        "checked": 1,
        "eligible": 1,
        "limited": False,
        "skipped": 0,
        "unsupported": 0,
    }
    r = {
        "category": "standardized",
        "name": "ML-DSA",
        "kind": "declaration",
        "path": "a.h",
        "confidence": "high",
    }
    assert summarize([r], stats)["score"] is None
    r["kind"] = "call"
    assert summarize([r], stats)["score"] == 90
    assert summarize([r], dict(stats, dependency_coverage="partial"))["score"] is None
    s = summarize([r], dict(stats, limited=True, fully_analyzed=0))
    assert s["score"] is None and s["penalties"]["coverage"] == 20


def test_osv_limit_and_cancel():
    stop = threading.Event()
    calls = []

    def handle(request):
        size = len(json.loads(request.content)["queries"])
        calls.append(size)
        if len(calls) == 18:
            stop.set()
        return httpx.Response(200, json={"results": [{}] * size})

    graph = {
        "issues": [],
        "nodes": [
            {"name": f"pkg{i}", "version": "1.0.0", "ecosystem": "npm", "lock": "lock"}
            for i in range(1679)
        ],
    }
    for expected in ["completed", "partial"]:
        assert (
            audit(
                graph, time.monotonic() + 20, stop, httpx.MockTransport(handle)
            ).status
            == expected
        )
        if expected == "completed":
            assert calls == [100] * 16 + [79]


def test_audits(tmp_path, monkeypatch):
    for adapter in (npm.NpmAuditAdapter, pip.PipAuditAdapter):
        monkeypatch.setattr(adapter, "executable", lambda self: "local")
        monkeypatch.setattr(adapter, "get_version", lambda self: "1")
    for p in ["one", "two"]:
        (tmp_path / p).mkdir()
        (tmp_path / p / "package-lock.json").write_text("{}")

    def result(text="", timeout=False):
        return NS(timed_out=timeout, error=None, returncode=0, stderr="", stdout=text)

    results = iter([result(timeout=True), result('{"vulnerabilities":{}}')])
    monkeypatch.setattr(npm, "run_safe_subprocess", lambda *a, **kw: next(results))
    assert npm.NpmAuditAdapter().run(tmp_path, {}).status == "partial"
    (tmp_path / "requirements.txt").write_text(
        "-c constraints.txt\nsample\nunresolved>=1"
    )
    (tmp_path / "constraints.txt").write_text("sample==1.2")

    def check(cmd, cwd, timeout):
        from app.core.limits import sandbox_policy

        read_only_dirs, writable_dirs, allow_network = sandbox_policy.get()
        assert not writable_dirs
        assert allow_network is True and len(read_only_dirs) == 1
        assert str(read_only_dirs[0]) == str(cwd) and str(cwd) != str(tmp_path)
        from pathlib import Path

        assert Path(cmd[2]).read_text() == "sample==1.2" and "--disable-pip" in cmd
        return result('[{"name":"sample","version":"1.2","vulns":[]}]')

    monkeypatch.setattr(pip, "run_safe_subprocess", check)
    assert pip.PipAuditAdapter().run(tmp_path, {}).status == "partial"


def test_bundled_sample_reports():
    from asgi_client import TestClient

    from app.main import app

    assert (
        context("app.py", source_url="https://github.com/example/vuln-python-app")[2]
        == 1
    )
    with TestClient(app) as c:
        sid = c.post(
            "/api/scans",
            json={
                "sample_name": "vuln-python-app",
                "profile": "comprehensive",
                "selected_analyzers": ["ruff"],
            },
        ).json()["id"]
        scan = c.get("/api/scans/" + sid).json()
        score = scan["intelligence_summary"]["exposure"]
        base = "/api/reports/" + sid + "?format="
        report = c.get(base + "json").json()
        run = c.get(base + "sarif").json()["runs"][0]
        assert report["scan"]["exposure"] == score == run["properties"]["exposure"]
        assert "Contextual exposure" in c.get(base + "html").text
        assert report["findings"] and all(
            f["exposure"]["context"] == "intentional fixture"
            for f in report["findings"]
        )
        assert all(
            f["exposure"]["weight"] == 1 for f in report["findings"] if f["is_secret"]
        )
        assert report["quantum"]["summary"]["score"] is None


def test_bad_osv_row():
    graph = {
        "nodes": [
            {"name": "sample", "version": "1", "ecosystem": "npm", "lock": "file"}
        ],
        "issues": [],
    }
    response = httpx.MockTransport(
        lambda request: httpx.Response(200, json={"results": [{"error": "unknown"}]})
    )
    assert (
        audit(graph, time.monotonic() + 20, threading.Event(), response).status
        == "failed"
    )


def test_coverage_reason_partition():
    from app.quantum.discovery import discover_detailed

    def reason(code):
        return discover_detailed("a.py", code, lambda: None)[1]

    dense = b"hashlib.sha256(data)\n" * 101
    assert reason(b"hashlib.sha256(data)") is None
    assert reason(b"hashlib.sha256(") == "syntax_recovery"
    assert reason(dense) == "file_observation_limit"
    assert reason(dense + b"hashlib.sha256(") == "syntax_and_file_observation_limit"


def test_inventory_search_column():
    from app.quantum.engine import search_text
    from app.quantum.models import Asset

    item = {
        "usage": "TEST",
        "parameter": "SLH-DSA-SHA2-128s",
        "path": "\u00df" * 960,
        "name": "SLH-DSA",
    }
    index = search_text(item)
    assert len(index) == Asset.search.type.length
    assert index.startswith("test slh-dsa-sha2-128s slh-dsa")

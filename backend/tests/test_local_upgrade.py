import io
import zipfile
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest
from asgi_client import TestClient

from app.core.config import Settings
from app.core.security import (
    SecurityValidationError,
    redact_secrets,
    scrub_subprocess_env,
)
from app.engines.analyzers.policy import PolicyAdapter
from app.engines.ingestion import (
    cleanup_ingested,
    ingest_github_repository,
    safe_extract_zip,
)
from app.engines.normalizer import NormalizedFinding, normalize_relative_path
from app.intelligence.context_extractor import enrich_findings_with_context
from app.intelligence.dependencies import extract_dependencies
from app.intelligence.origins import inspect_origins
from app.main import app
from app.ml.clustering import cluster_similar_findings, deduplicate_findings
from app.services.interchange import sarif, sbom


def row(rule, **kwargs):
    return NormalizedFinding(
        rule, rule, "review", "a.py", 1, 1, "medium", "medium", "tool", **kwargs
    ).finalize()


def test_separate_advisories():
    a, b = [
        row(name, category="dependency", cwe_id="CWE-1035")
        for name in ("first", "second")
    ]
    assert len(deduplicate_findings([a, b])[0]) == 2
    assert (
        normalize_relative_path("./.github/workflows/build.yml", "")
        == ".github/workflows/build.yml"
    )


def test_cluster_multiple_blocks():
    rows = [row(f"unique{i}") for i in range(270)] + [row("unique0")]
    cluster_similar_findings(rows, 0.99)
    assert rows[-1].cluster_id == rows[0].cluster_id
    assert len({r.cluster_id for r in rows}) == 270


def test_suppress_adjacent_evidence(tmp_path):
    (tmp_path / "a.py").write_text("unusual-private-value")
    rows = [
        row("credential", is_secret=True),
        row("review", evidence="unusual-private-value"),
    ]
    enrich_findings_with_context(rows, tmp_path, {})
    assert "unusual-private-value" not in str(rows)


def test_child_environment(monkeypatch):
    monkeypatch.setenv("REDIS_URL", "sensitive")
    monkeypatch.setenv("PYTHONPATH", "untrusted")
    assert not {"REDIS_URL", "PYTHONPATH"} & scrub_subprocess_env().keys()
    assert "password" not in redact_secrets("https://user:password@host/a")


def test_collision(tmp_path):
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as z:
        z.writestr("root/file", "a")
        z.writestr("other/file", "b")
    with pytest.raises(SecurityValidationError):
        safe_extract_zip(tmp_path / "a.zip", tmp_path / "dest", Settings())


def test_policy_controls(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        "FROM base:latest AS compiler\nFROM compiler\nFROM scratch\nFROM image@sha256:"
        + "a" * 64
    )
    wf = tmp_path / ".github/workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text(
        "steps:\n  - uses: org/test@v1\n  - uses: org/test@" + "b" * 40
    )
    result = PolicyAdapter().run(tmp_path, {})
    assert result.status == "completed"
    assert sorted(f.start_line for f in result.findings) == [1, 2]
    (wf / "broken.yml").write_text("[")
    assert PolicyAdapter().run(tmp_path, {}).status == "partial"


def test_grammars_and_content_reuse(tmp_path):
    files = {
        "run.rs": "fn main() { compute(); }",
        "lib.rs": "fn compute() {}",
        "lib.rb": "def hello\nend",
    }
    for name, content in files.items():
        (tmp_path / name).write_text(content)
    inspect_origins(tmp_path, list(files), incremental=True)
    (tmp_path / "lib.rb").write_text("def changed_for_this_test\nend")
    from app.intelligence import ast_parser

    ast_parser._cache.clear()
    inspect_origins(tmp_path, ["run.rs", "lib.rs"], incremental=True)
    _, summary, *_ = inspect_origins(tmp_path, list(files), incremental=True)
    assert summary["syntax_reused"] == 2
    assert summary["files_tree_sitter_parsed"] == 3
    assert summary["module_edges"] == [
        {"source": "run.rs", "target": "lib.rs", "calls": 1}
    ]


def test_inventory_and_graph(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"dependencies":{"pkg":"git+https://user:pass@host/project"}}'
    )
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nserde = "1"')
    (tmp_path / "Gemfile.lock").write_text("    rack (1.0)")
    deps = extract_dependencies(
        tmp_path, ["package.json", "Cargo.toml", "Gemfile.lock"]
    )
    scan = SimpleNamespace(
        intelligence_summary={"dependencies": deps},
        analyzer_statuses=[],
        status="completed",
    )
    result = sbom(scan)
    assert "pass@" not in str(deps)
    assert len(result["dependencies"]) == 3
    assert len(result["components"]) == 6
    item = row("secret", is_secret=True)
    item.file_path = "../elsewhere"
    assert "locations" not in sarif(scan, [item])["runs"][0]["results"][0]


def test_public_pr_pinned_snapshot():
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("org-repo-abcdef0/readme.md", "text")
    sha = "abcdef0" + "0" * 33
    with patch(
        "app.engines.ingestion._follow_safe_get",
        side_effect=[
            httpx.Response(200, json={"default_branch": "main", "private": False}),
            httpx.Response(200, json={"head": {"sha": sha}}),
            httpx.Response(200, content=archive.getvalue()),
        ],
    ) as call:
        result = ingest_github_repository("https://github.com/org/repo", public_pr=2)
    try:
        assert call.call_args.args[1].endswith("/zipball/" + sha)
        assert result.branch == "refs/pull/2/head" and result.commit_sha == sha
    finally:
        cleanup_ingested(result)


def test_export_routes_and_adapter_failure(tmp_path, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "samples_dir", tmp_path)
    sample = tmp_path / "test-policy"
    sample.mkdir()
    (sample / "Dockerfile").write_text("FROM base:latest")
    (sample / "Cargo.toml").write_text('[dependencies]\na = "2"')
    with (
        TestClient(app) as client,
        patch(
            "app.engines.analyzers.bandit_adapter.BanditAdapter.run",
            side_effect=ValueError("private"),
        ),
    ):
        resp = client.post(
            "/api/scans",
            json={
                "sample_name": "test-policy",
                "selected_analyzers": ["build-policy", "bandit"],
            },
        )
        sid = resp.json()["id"]
        scan = client.get("/api/scans/" + sid).json()
        assert scan["status"] == "partial" and "partial" in scan["progress_stage"]
        assert "private" not in str(scan["analyzer_statuses"])
        url = "/api/reports/" + sid + "?download=true&format="
        assert (
            client.get(url + "sarif").json()["runs"][0]["results"][0]["level"] == "note"
        )
        assert client.get(url + "sbom").json()["bomFormat"] == "CycloneDX"
        with patch("app.api.routes.account", return_value="different"):
            assert client.get(url + "sarif").status_code == 404
            assert client.get(url + "sbom").status_code == 404


def test_process_limits(tmp_path):
    import sys

    from app.core.security import run_safe_subprocess

    noisy = run_safe_subprocess(
        [sys.executable, "-c", "print('a'*20000)"], tmp_path, max_output_bytes=128
    )
    assert noisy.error and not noisy.stdout
    slow = run_safe_subprocess(
        [sys.executable, "-c", "import time; time.sleep(3)"], tmp_path, timeout=0.2
    )
    assert slow.timed_out


def test_untrusted_tool_configuration(tmp_path):
    with zipfile.ZipFile(tmp_path / "sample.zip", "w") as z:
        z.writestr("root/.bandit", "ignored")
        z.writestr("root/.semgrepignore", "ignored")
        z.writestr("root/test.py", "pass")
    files, _, _, reasons = safe_extract_zip(
        tmp_path / "sample.zip", tmp_path / "out", Settings()
    )
    assert files == ["test.py"] and reasons["untrusted_analyzer_config"] == 2


def test_local_capacity_guard():
    from threading import BoundedSemaphore

    slots = BoundedSemaphore(1)
    slots.acquire()
    with TestClient(app) as client, patch("app.api.routes._slots", slots):
        reply = client.post("/api/scans", json={"sample_name": "vuln-node-app"})
        assert reply.status_code == 503
        slots.release()
        reply = client.post(
            "/api/scans",
            json={
                "sample_name": "vuln-node-app",
                "selected_analyzers": ["build-policy"],
            },
        )
        assert reply.status_code == 202
        assert slots.acquire(blocking=False)


def test_gitleaks_invalid_shape():
    from pathlib import Path

    from app.engines.analyzers.gitleaks_adapter import parse_gitleaks_json

    with pytest.raises(ValueError):
        parse_gitleaks_json("{}", Path("."))

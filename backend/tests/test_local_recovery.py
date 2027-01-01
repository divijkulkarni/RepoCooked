"""Local resource, recovery and cache regressions. All data lives in test DBs."""

import json
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from asgi_client import TestClient, completed_scan

from app.core.config import Settings, get_settings
from app.core.database import SessionLocal, init_db
from app.core.limits import tool_scope
from app.core.security import run_safe_subprocess
from app.engines.analyzers.ruff_adapter import RuffAdapter
from app.engines.sandbox import command
from app.intelligence.advisories import audit
from app.intelligence.lock_graph import lock_graph
from app.main import app
from app.models.entities import Repository, Scan
from app.services import local_jobs as jobs
from app.services.interchange import sbom


@pytest.fixture
def job():
    init_db()
    with SessionLocal.begin() as db:
        repo = Repository(
            name="queue",
            url="sample://" + str(uuid.uuid4()),
            owner="test",
            source_type="sample",
        )
        scan = Scan(
            repository=repo,
            job_options={
                "sample_name": "vuln-python-app",
                "selected_analyzers": ["ruff"],
            },
        )
        db.add(scan)
        db.flush()
        sid = scan.id
    yield sid
    with SessionLocal.begin() as db:
        s = db.get(Scan, sid)
        if s.status in ("queued", "running"):
            s.status = "cancelled"


def test_atomic_claim(job):
    def submit(_):
        with SessionLocal.begin() as db:
            return jobs.claim(db, job, time.time())

    with ThreadPoolExecutor(4) as pool:
        assert sum(bool(r) for r in pool.map(submit, range(8))) == 1


def test_retry_backoff_and_limit(job, monkeypatch):
    monkeypatch.setattr(get_settings(), "local_retries", 1)
    with SessionLocal.begin() as db:
        first = jobs.claim(db, job, 100)
        assert jobs.retry(db, job, first, 102, "transport")
        assert not jobs.claim(db, job, 103)
        second = jobs.claim(db, job, 105)
        assert second["_lease"] != first["_lease"]
        assert not jobs.retry(db, job, first, 105, "old worker")
        assert jobs.retry(db, job, second, 106, "transport")
        assert db.get(Scan, job).status == "failed"


def test_stale_lease_fences_commit(job):
    with SessionLocal.begin() as db:
        opts = jobs.claim(db, job, 10)
    jobs.reconcile()
    with SessionLocal() as db:
        assert db.get(Scan, job).status == "queued"
        db.info["lease"] = (job, opts["_lease"], threading.Event())
        with pytest.raises(jobs.LostClaim):
            jobs.commit(db)


def test_restart_dispatches_committed_row(job):
    with TestClient(app) as c:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            row = c.get("/api/scans/" + job).json()
            if row["status"] == "completed":
                break
            time.sleep(0.2)
        assert row["status"] == "completed", row.get("error_message")
        assert row["total_findings"] > 0


def test_cancel_running_and_foreign_owner(job):
    with SessionLocal.begin() as db:
        opts = jobs.claim(db, job, time.time())
    url = f"/api/scans/{job}/cancel"
    with TestClient(app) as c:
        with patch("app.api.routes.account", return_value="different"):
            assert c.post(url).status_code == 404
        assert c.post(url).json()["status"] == "cancelled"
        assert c.post(url).status_code == 200
    with SessionLocal() as db:
        db.info["lease"] = (job, opts["_lease"], threading.Event())
        with pytest.raises(jobs.LostClaim):
            jobs.commit(db)


def test_cancel_before_claim(job):
    with SessionLocal() as db:
        assert jobs.cancel(db, db.get(Scan, job))
        assert not jobs.claim(db, job, time.time())


def test_bounded_cli(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "fixture")
    stop = threading.Event()
    token = tool_scope.set((Settings(tool_scratch_mb=8), stop))

    def run(code):
        return run_safe_subprocess([sys.executable, "-c", code], tmp_path, timeout=5)

    try:
        result = run("import os;print(os.getenv('GITHUB_TOKEN'),os.getenv('HOME'))")
        assert result.returncode == 0 and result.stdout.startswith("None ")
        assert not Path(result.stdout.strip()[5:]).exists()
        result = run(
            "import os;open(os.path.join(os.environ['HOME'],'temp'),'wb').write(b'x'*9500000)"
        )
        assert result.error or result.returncode != 0
        stop.set()
        assert run("print(1)").error
    finally:
        tool_scope.reset(token)


@pytest.mark.parametrize(
    "program", ["while True: pass", "buf=bytearray(200*1024*1024)"]
)
def test_resource_enforcement(tmp_path, program):
    token = tool_scope.set(
        (Settings(tool_memory_mb=128, tool_cpu_seconds=1), threading.Event())
    )
    try:
        outcome = run_safe_subprocess(
            [sys.executable, "-c", program], tmp_path, timeout=12
        )
        assert outcome.returncode != 0 and not outcome.timed_out
    finally:
        tool_scope.reset(token)


def test_offline_command(tmp_path):
    cfg = Settings(sandbox_image="sha256:" + "a" * 64)
    args = command("docker", "test", tmp_path, RuffAdapter(), cfg, 30)
    assert {
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--pull=never",
        "--rm",
    } <= set(args)
    assert "target=/snapshot,readonly" in " ".join(args)
    assert not any("docker.sock" in a or "TOKEN" in a for a in args)
    with pytest.raises(ValueError):
        Settings(sandbox_image="latest")


def test_real_delta_parity_and_invalidation(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "samples_dir", tmp_path)
    name = "delta-" + uuid.uuid4().hex
    src = tmp_path / name
    src.mkdir()
    (src / "same.py").write_text("assert True\n")
    (src / "change.py").write_text("assert True\n")
    (src / "remove.py").write_text("assert True\n")
    with TestClient(app) as c:

        def run(mode="auto"):
            resp = c.post(
                "/api/scans",
                json={
                    "sample_name": name,
                    "selected_analyzers": ["ruff", "bandit"],
                    "scan_mode": mode,
                },
            )
            sid = resp.json()["id"]
            row = completed_scan(c, sid)
            results = c.get("/api/findings/" + sid).json()["findings"]
            return row["intelligence_summary"]["incremental"], sorted(
                f["fingerprint"] for f in results
            )

        first, original = run("full")
        assert original and not first["tools"]
        (src / "change.py").write_text("value = 1\n")
        (src / "remove.py").unlink()
        (src / "added.py").write_text("assert False\n")
        update, actual = run("verify")
        assert (
            update["added"],
            update["modified"],
            update["deleted"],
            update["unchanged"],
        ) == (1, 1, 1, 1)
        assert set(update["tools"]) == {"bandit", "ruff"}
        assert all(
            tool["verified"] and tool["reused_findings"]
            for tool in update["tools"].values()
        )
        cached, repeated = run()
        assert repeated == actual != original and cached["compatible"]
        (src / "requirements.txt").write_text("sample==1.0")
        invalid, repeated = run()
        assert not invalid["compatible"] and not invalid["tools"] and repeated == actual
        with patch("app.services.incremental.signature", return_value="new-policy"):
            assert not run()[0]["compatible"]


def test_dashboard_isolation_and_invalidation(job):
    with TestClient(app) as c:

        def count():
            return c.get("/api/dashboard/summary").json()["total_scans"]

        before = count()
        assert before > 0
        with patch("app.api.routes.account", return_value="dashboard-absent"):
            assert count() == 0
        with SessionLocal.begin() as db:
            db.add(Scan(repository_id=db.get(Scan, job).repository_id, status="failed"))
        assert count() == before + 1


def test_lock_graph_nested_resolution(tmp_path):
    packages = {
        "": {"dependencies": {"a": "1", "b": "1"}},
        "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "2"}},
        "node_modules/b": {"version": "1.0.0"},
        "node_modules/a/node_modules/b": {
            "version": "2.0.0",
            "dependencies": {"a": "1"},
        },
    }
    path = tmp_path / "package-lock.json"
    path.write_text(json.dumps({"packages": packages}))
    graph = lock_graph(tmp_path, [path.name])
    assert graph["edges"] == [[0, 2], [2, 0]]
    assert [n["depth"] for n in graph["nodes"]] == [1, 1, 2]
    assert graph["coverage"] == "parsed"
    from types import SimpleNamespace

    scan = SimpleNamespace(
        intelligence_summary={"dependencies": {"graph": graph}}, analyzer_statuses=[]
    )
    assert {"ref": "locked-0", "dependsOn": ["locked-2"]} in sbom(scan)["dependencies"]


@pytest.mark.parametrize(
    "file,content",
    [
        (
            "uv.lock",
            '[[package]]\nname="root"\nsource={virtual="."}\ndependencies=[{name="a"}]\n[[package]]\nname="a"\nversion="1"\ndependencies=[{name="b"}]\n[[package]]\nname="b"\nversion="2"',
        ),
        (
            "Cargo.lock",
            '[[package]]\nname="root"\ndependencies=["a"]\n[[package]]\nname="a"\nversion="1"\nsource="registry"\ndependencies=["b 2"]\n[[package]]\nname="b"\nversion="2"\nsource="registry"',
        ),
        (
            "poetry.lock",
            '[[package]]\nname="a"\nversion="1"\ndependencies={b="*"}\n[[package]]\nname="b"\nversion="2"',
        ),
        (
            "composer.lock",
            '{"packages":[{"name":"a","version":"1","require":{"b":"*"}},{"name":"b","version":"2"}]}',
        ),
    ],
)
def test_lock_formats(tmp_path, file, content):
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies=["a"]')
    (tmp_path / "composer.json").write_text('{"require":{"a":"*"}}')
    (tmp_path / file).write_text(content)
    graph = lock_graph(tmp_path, [file])
    assert [n["depth"] for n in graph["nodes"]] == [1, 2]
    assert graph["edges"] == [[0, 1]]


def test_malformed_and_unsupported_graph(tmp_path):
    (tmp_path / "Cargo.lock").write_text("bad")
    assert lock_graph(tmp_path, ["Cargo.lock", "yarn.lock"])["coverage"] == "partial"


def test_advisory_privacy_and_fix_ranges():
    graph = {
        "nodes": [
            {
                "name": "sample",
                "version": "1.2.0",
                "ecosystem": "npm",
                "lock": "private-folder/package-lock.json",
            }
        ],
        "issues": {},
    }

    def reply(req):
        assert req.url.host == "api.osv.dev" and b"private-folder" not in req.content
        if req.method == "POST":
            return httpx.Response(
                200, json={"results": [{"vulns": [{"id": "TEST-1"}]}]}
            )
        return httpx.Response(
            200,
            json={
                "affected": [
                    {
                        "package": {"name": "sample", "ecosystem": "npm"},
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [
                                    {"introduced": "1"},
                                    {"fixed": "1.3.0"},
                                    {"introduced": "2"},
                                    {"fixed": "3"},
                                ],
                            }
                        ],
                    }
                ]
            },
        )

    result = audit(
        graph, time.monotonic() + 10, threading.Event(), httpx.MockTransport(reply)
    )
    assert result.status == "completed" and len(result.findings) == 1
    assert graph["nodes"][0]["advisories"][0]["fixes"] == ["1.3.0"]
    result = audit(
        graph,
        time.monotonic() + 10,
        threading.Event(),
        httpx.MockTransport(
            lambda req: httpx.Response(302, headers={"location": "http://localhost"})
        ),
    )
    assert result.status == "failed"


def test_offline_unavailable_never_runs_on_host(tmp_path):
    from app.engines.sandbox import isolated

    cfg = Settings(sandbox_image="sha256:" + "1" * 64)
    with (
        patch("app.engines.sandbox.shutil.which", return_value=None),
        patch.object(RuffAdapter, "run", side_effect=AssertionError("native fallback")),
    ):
        assert isolated(RuffAdapter(), tmp_path, cfg, 5).status == "unavailable"


def test_advisory_page_is_not_complete():
    graph = {
        "nodes": [
            {
                "name": "sample",
                "version": "1",
                "ecosystem": "npm",
                "lock": "package-lock.json",
            }
        ],
        "issues": {},
    }
    response = httpx.MockTransport(
        lambda req: httpx.Response(200, json={"results": [{"next_page_token": "next"}]})
    )
    assert (
        audit(graph, time.monotonic() + 3, threading.Event(), response).status
        == "partial"
    )


def test_scratch_budget(tmp_path):
    ctx = tool_scope.set((Settings(tool_scratch_mb=8), threading.Event()))
    try:
        outcome = run_safe_subprocess(
            [
                sys.executable,
                "-c",
                "import tempfile,pathlib;pathlib.Path(tempfile.gettempdir(),'big').write_bytes(bytes(9<<20))",
            ],
            tmp_path,
            timeout=12,
        )
        assert outcome.error and "scratch" in outcome.error.lower()
    finally:
        tool_scope.reset(ctx)


def test_scratch_ceiling_includes_partial_writes(tmp_path):
    from app.core.limits import scratch_over

    (tmp_path / "a").write_bytes(b"1234")
    (tmp_path / "b").write_bytes(b"56")
    assert not scratch_over(tmp_path, 7)
    assert scratch_over(tmp_path, 6)
    assert scratch_over(tmp_path, 5)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux stack limits")
def test_linux_semgrep_stack_reservation(tmp_path):
    # A trusted stand-in reports the process limits without running a scanner.
    probe = tmp_path / "semgrep"
    probe.write_text(
        f"#!{sys.executable} -I\n"
        "import resource\n"
        "print(*resource.getrlimit(resource.RLIMIT_STACK), "
        "resource.getrlimit(resource.RLIMIT_AS)[0])\n"
    )
    probe.chmod(0o700)
    ctx = tool_scope.set((Settings(), threading.Event()))
    try:
        result = run_safe_subprocess([str(probe)], tmp_path, timeout=12)
        assert result.returncode == 0, result.error
        stack, ceiling, memory = map(int, result.stdout.split())
        assert 0 < stack <= ceiling <= 2 << 20
        assert 0 < memory <= Settings().tool_memory_mb << 20
    finally:
        tool_scope.reset(ctx)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux process limits")
@pytest.mark.parametrize("name", ["gitleaks", "npm", "npm-cli.js", "ruff"])
def test_linux_scanner_reservations(tmp_path, name):
    probe = tmp_path / name
    probe.write_text(
        f"#!{sys.executable} -I\n"
        "import os, resource\n"
        "print(os.getenv('MALLOC_ARENA_MAX'), os.getenv('NODE_OPTIONS'), "
        "os.getenv('GOMAXPROCS'), resource.getrlimit(resource.RLIMIT_AS)[0])\n"
    )
    probe.chmod(0o700)
    cfg = Settings()
    ctx = tool_scope.set((cfg, threading.Event()))
    try:
        result = run_safe_subprocess([str(probe)], tmp_path, timeout=12)
        assert result.returncode == 0, result.error
        arena = "None" if name == "ruff" else "1"
        node = (
            "--jitless --max-old-space-size=192" if name.startswith("npm") else "None"
        )
        go = "1" if name == "gitleaks" else "None"
        fields, memory = result.stdout.strip().rsplit(" ", 1)
        assert fields == f"{arena} {node} {go}"
        assert 0 < int(memory) <= cfg.tool_memory_mb << 20
    finally:
        tool_scope.reset(ctx)

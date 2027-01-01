import io
import json
import threading
import time
import zipfile
from types import SimpleNamespace

import pytest
from asgi_client import TestClient, completed_scan

from app.core.config import get_settings
from app.core.security import SecurityValidationError
from app.engines import uploads
from app.main import app
from app.services import analyzer_slots as slots


def make_zip(name="main.py", content=b"print(1)", mode=0):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        info = zipfile.ZipInfo(name)
        info.external_attr = mode << 16
        archive.writestr(info, content)
    return out.getvalue()


@pytest.fixture
def store(tmp_path, monkeypatch):
    base = tmp_path / "spool"
    monkeypatch.setenv("RC_UPLOAD_DIR", str(base))
    monkeypatch.setattr(
        uploads, "scan_workspace", SimpleNamespace(get=lambda: tmp_path)
    )
    return base


@pytest.mark.parametrize(
    "path,mode",
    [
        ("../x.py", 0),
        ("/etc/example", 0),
        ("C:/test", 0),
        ("a/../b", 0),
        ("x.py", 0o120777),
        ("CON.py", 0),
        ("a/" * 81 + "x", 0),
        ("foo.py", 0o010600),
        ("nested//b", 0),
    ],
)
def test_invalid_zip_rejected_and_cleaned(store, path, mode):
    key = "0" * 32
    uploads.path_for(key).write_bytes(make_zip(path, mode=mode))
    with pytest.raises(SecurityValidationError):
        uploads.ingest(key, get_settings())
    assert not list(store.parent.glob("codeguard_repo_*"))


@pytest.mark.parametrize(
    "option", ["max_file_bytes", "max_extracted_bytes", "max_archive_bytes"]
)
def test_limits(store, option):
    key = "a" * 32
    uploads.path_for(key).write_bytes(make_zip())
    with pytest.raises(SecurityValidationError):
        uploads.ingest(key, get_settings().model_copy(update={option: 1}))


def test_archive_count_and_duplicate():
    members = [zipfile.ZipInfo("test.py"), zipfile.ZipInfo("other.py")]
    with pytest.raises(SecurityValidationError):
        uploads.validate(members, get_settings().model_copy(update={"max_files": 1}))
    members[0].flag_bits = 1
    with pytest.raises(SecurityValidationError):
        uploads.validate(members, get_settings())


def test_zip_routes(store):
    headers = {
        "Content-Type": "application/zip",
        "X-Scan-Options": json.dumps({"profile": "quantum"}),
    }
    with TestClient(app) as client:
        for content in [b"", b"not a zip" * 5]:
            assert (
                client.post(
                    "/api/scans/zip", headers=headers, content=content
                ).status_code
                == 400
            )
        assert client.post("/api/scans/zip", content=make_zip()).status_code == 415
        assert client.post("/api/repos", content=b"a" * 66000).status_code == 413
        response = client.post(
            "/api/scans/zip", headers=headers, content=make_zip("main.py", b"#" * 70000)
        )
        assert response.status_code == 202, response.text
        row = completed_scan(client, response.json()["id"])
        assert row["files_scanned"] == 1 and row["overall_risk_score"] is None
        assert not list(store.glob("*.zip"))
        assert (
            client.post(
                "/api/scans", json={"repository_id": row["repository_id"]}
            ).status_code
            == 400
        )


def test_cleanup_expired(store):
    uploads.path_for("1" * 32).touch()
    unrelated = store / "keep.zip"
    unrelated.touch()
    uploads.sweep(-1)
    assert list(store.iterdir()) == [unrelated]


def test_retry_only_transient_timeout(monkeypatch):
    monkeypatch.setattr(slots, "free_memory_mb", lambda: 2048)
    calls = []

    def invoke(budget):
        calls.append(budget)
        return SimpleNamespace(status="timeout", diagnostics={})

    result = slots.run_with_budget(
        SimpleNamespace(name="semgrep"),
        invoke,
        threading.Event(),
        time.monotonic() + 200,
        90,
        True,
    )
    assert (
        calls == [90, 60]
        and result.status == "timeout"
        and result.diagnostics["attempts"] == 2
    )
    calls.clear()
    slots.run_with_budget(
        SimpleNamespace(name="ruff"),
        invoke,
        threading.Event(),
        time.monotonic() + 200,
        90,
        True,
    )
    assert calls == [90]


def test_no_retry_after_cancel(monkeypatch):
    stop = threading.Event()
    stop.set()
    monkeypatch.setattr(slots, "free_memory_mb", lambda: 500)
    with pytest.raises(TimeoutError):
        slots.run_with_budget(
            SimpleNamespace(name="semgrep"),
            lambda _: pytest.fail("cancelled"),
            stop,
            time.monotonic() + 100,
            40,
            True,
        )


def test_staging_separation():
    from pathlib import Path

    import yaml

    cfg = yaml.safe_load(
        (Path(__file__).parents[2] / "compose.production.yml").read_text()
    )
    for name, settings in cfg["services"].items():
        assert ("uploads:/uploads" in settings.get("volumes", [])) == (
            name in {"worker", "backend"}
        )
    assert "noexec" in cfg["volumes"]["uploads"]["driver_opts"]["o"]


def test_partial_tool_failure_preserves_evidence_without_green_status(
    store, monkeypatch
):
    from app.engines.analyzers.base import AnalyzerResult
    from app.engines.analyzers.ruff_adapter import RuffAdapter

    def timed_out(self, *args, **kwargs):
        return AnalyzerResult(
            self.name, self.display_name, self.target_languages, "timeout"
        )

    monkeypatch.setattr(RuffAdapter, "run", timed_out)
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as z:
        z.writestr("Dockerfile", "FROM scratch\nUSER 1000\n")
        z.writestr("src/control.py", "print(1)")
    with TestClient(app) as client:
        response = client.post(
            "/api/scans/zip",
            content=stream.getvalue(),
            headers={
                "Content-Type": "application/zip",
                "X-Scan-Options": json.dumps(
                    {
                        "selected_analyzers": ["ruff", "build-policy"],
                        "scan_mode": "full",
                    }
                ),
            },
        )
        sid = response.raise_for_status().json()["id"]
        for _ in range(100):
            row = client.get("/api/scans/" + sid).json()
            if row["status"] not in {"queued", "running"}:
                break
            time.sleep(0.1)
        assert row["status"] == "partial"
        assert client.get("/api/reports/" + sid + "?format=sarif").is_success
        assert not list(store.glob("*.zip"))


def test_duplicate_case_and_corrupt_directory(store, tmp_path):
    path = uploads.path_for("3" * 32)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("root/test.py", "print(1)")
        z.writestr("root/Test.py", "print(2)")
    with pytest.raises(SecurityValidationError):
        uploads.ingest("3" * 32, get_settings())
    path.write_bytes(path.read_bytes()[:-6])
    with pytest.raises(SecurityValidationError):
        uploads.ingest("3" * 32, get_settings())
    assert not list(tmp_path.glob("codeguard_repo_*"))


def test_saturated_lane_expires_and_releases_after_failure():
    lane = slots.Slots(1)
    stop = threading.Event()
    with pytest.raises(RuntimeError), lane.claim(stop, time.monotonic() + 5) as first:
        assert first
        with lane.claim(stop, time.monotonic() + 0.02) as second:
            assert not second
        raise RuntimeError("adapter failed")
    with lane.claim(stop, time.monotonic() + 5) as recovered:
        assert recovered
    assert lane.running == 0 and not lane.waiting


def test_waiting_lane_cancellation_does_not_claim_slot():
    lane = slots.Slots(1)
    stop = threading.Event()
    results = []

    def queued():
        with lane.claim(stop, time.monotonic() + 10) as acquired:
            results.append(acquired)

    with lane.claim(threading.Event(), time.monotonic() + 5) as first:
        assert first
        waiter = threading.Thread(target=queued)
        waiter.start()
        try:
            with lane.condition:
                assert lane.condition.wait_for(lambda: bool(lane.waiting), timeout=2)
        finally:
            stop.set()
            waiter.join(3)
        assert results == [False] and lane.running == 1
    assert lane.running == 0 and not lane.waiting


@pytest.mark.parametrize("version,expected", [("1.190.0", True), ("1.95.0", False)])
def test_windows_semgrep_project_root(tmp_path, monkeypatch, version, expected):
    from app.engines.analyzers import semgrep_adapter as sg

    tool = sg.SemgrepAdapter()
    monkeypatch.setattr(sg, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(tool, "executable", lambda: "semgrep.exe")
    monkeypatch.setattr(tool, "get_version", lambda: version)
    commands = []
    monkeypatch.setattr(
        sg, "run_safe_subprocess", lambda cmd, **kw: commands.append(cmd)
    )
    monkeypatch.setattr(sg, "interpret", lambda *args: None)
    tool.run(tmp_path, {})
    command = commands[0]
    assert command[-1] == str(tmp_path)
    assert ("--project-root" in command) == expected
    if expected:
        assert command[-3:-1] == ["--project-root", str(tmp_path.resolve())]

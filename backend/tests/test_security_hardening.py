"""Adversarial security regression suite covering isolation, archives, IPC, and desktop defenses."""

from __future__ import annotations

import io
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from threading import Event

import pytest
import yaml

from app.core.config import Settings
from app.core.limits import last_isolation, scratch_over, tool_scope
from app.core.security import (
    SecurityValidationError,
    redact_secrets,
    run_safe_subprocess,
    safe_resolve_child,
    scrub_subprocess_env,
    validate_branch_name,
    validate_github_repo_url,
    validate_outbound_url,
)
from app.desktop import desktop_app
from app.engines import runner, uploads
from app.engines.ingestion import _should_skip_relative_path, safe_extract_zip
from tests.asgi_client import TestClient


def _make_zip(entries: list[tuple[str, bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED
            if mode:
                info.external_attr = mode << 16
            zf.writestr(info, data)
    return buf.getvalue()


def test_zip_traversal_and_absolute_paths_blocked(tmp_path):
    cfg = Settings(max_files=50, max_file_bytes=65536, max_extracted_bytes=262144)
    for bad_name in [
        "root/../../escape.py",
        "../escape.py",
        "/etc/passwd",
        "root/C:/windows/win.ini",
        "root/sub\\..\\escape.py",
        "root/CON/file.py",
    ]:
        data = _make_zip([(bad_name, b"x=1\n", 0o100644)])
        zpath = tmp_path / "bad.zip"
        zpath.write_bytes(data)
        with zipfile.ZipFile(zpath) as zf, pytest.raises(SecurityValidationError):
            uploads.validate(zf.infolist(), cfg)


def test_zip_malicious_symlink_rejected(tmp_path):
    cfg = Settings(max_files=50, max_file_bytes=65536, max_extracted_bytes=262144)
    data = _make_zip([("root/link.py", b"/etc/passwd", 0o120777)])
    zpath = tmp_path / "link.zip"
    zpath.write_bytes(data)
    with zipfile.ZipFile(zpath) as zf, pytest.raises(SecurityValidationError):
        uploads.validate(zf.infolist(), cfg)
    # safe_extract_zip also skips symlinks defensively
    paths, _, skipped, reasons = safe_extract_zip(zpath, tmp_path / "out", cfg)
    assert paths == []
    assert skipped == 1
    assert reasons.get("symlink") == 1


def test_zip_bomb_extraction_limit_enforced(tmp_path):
    cfg = Settings(max_files=50, max_file_bytes=65536, max_extracted_bytes=65536)
    payload = b"A" * (256 * 1024)
    data = _make_zip([("root/bomb.txt", payload, 0o100644)])
    assert len(data) < 4096  # Highly compressed
    zpath = tmp_path / "bomb.zip"
    zpath.write_bytes(data)
    with zipfile.ZipFile(zpath) as zf, pytest.raises(SecurityValidationError):
        uploads.validate(zf.infolist(), cfg)
    # Even bypassing validate(), safe_extract_zip enforces actual decompressed size
    out = tmp_path / "extracted"
    paths, total, skipped, reasons = safe_extract_zip(zpath, out, cfg)
    assert paths == []
    assert total == 0
    assert skipped == 1
    assert reasons.get("oversized_file") == 1


def test_untrusted_repo_analyzer_config_excluded():
    for fname in [".bandit", ".semgrepignore", ".gitleaksignore", ".gitleaks.toml"]:
        assert _should_skip_relative_path((fname,)) == "untrusted_analyzer_config"


def test_subprocess_env_strips_synthetic_credentials_and_localappdata(monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "CODEGUARD_SYNTH_SECRET_AWS")
    monkeypatch.setenv("GITHUB_TOKEN", "CODEGUARD_SYNTH_SECRET_GH")
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@db/app")
    monkeypatch.setenv("LOCALAPPDATA", "/should/not/leak")
    monkeypatch.setenv("OPENAI_API_KEY", "CODEGUARD_SYNTH_SECRET_OAI")
    monkeypatch.setenv("GROQ_API_KEY", "CODEGUARD_SYNTH_SECRET_GROQ")
    env = scrub_subprocess_env()
    for key in (
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "DATABASE_URL",
        "LOCALAPPDATA",
        "OPENAI_API_KEY",
        "GROQ_API_KEY",
    ):
        assert key not in env
    assert env["PYTHONSAFEPATH"] == "1"
    assert env["PYTHONNOUSERSITE"] == "1"


def test_secret_redaction_covers_synthetic_tokens():
    sample = "token=CODEGUARD_SYNTH_SECRET_XYZ123 key=ghp_" + "a" * 36
    redacted = redact_secrets(sample)
    assert "CODEGUARD_SYNTH_SECRET_XYZ123" not in redacted
    assert "ghp_" + "a" * 36 not in redacted
    assert "***REDACTED***" in redacted


def test_safe_resolve_child_blocks_traversal_and_null_byte(tmp_path):
    with pytest.raises(SecurityValidationError):
        safe_resolve_child(tmp_path, "../outside.txt")
    with pytest.raises(SecurityValidationError):
        safe_resolve_child(tmp_path, "sub/file\x00.py")
    with pytest.raises(SecurityValidationError):
        safe_resolve_child(tmp_path, "/absolute/path")


def test_branch_and_repo_injection_blocked():
    for bad in ["--upload-pack=evil", "-b", "main..other", "a;id", "main\nfoo"]:
        with pytest.raises(SecurityValidationError):
            validate_branch_name(bad)
    for bad_url in [
        "http://github.com/owner/repo",
        "https://user:pass@github.com/owner/repo",
        "https://127.0.0.1/owner/repo",
        "https://evil.example/owner/repo",
        "https://github.com/owner/repo?q=1",
    ]:
        with pytest.raises(SecurityValidationError):
            validate_github_repo_url(bad_url)
    with pytest.raises(SecurityValidationError):
        validate_outbound_url(
            "https://127.0.0.1/test", {"github.com"}, resolve_dns=False
        )


def test_runner_mode_and_snapshot_boundaries():
    assert runner._tool_allowed("ruff", "offline") is True
    assert runner._tool_allowed("bandit", "offline") is True
    assert runner._tool_allowed("semgrep", "offline") is True
    assert runner._tool_allowed("gitleaks", "offline") is True
    assert runner._tool_allowed("build-policy", "offline") is True
    assert runner._tool_allowed("pip-audit", "offline") is False
    assert runner._tool_allowed("npm-audit", "offline") is False

    assert runner._tool_allowed("pip-audit", "advisory") is True
    assert runner._tool_allowed("npm-audit", "advisory") is True
    assert runner._tool_allowed("ruff", "advisory") is False
    assert runner._tool_allowed("semgrep", "advisory") is False
    assert runner._tool_allowed("gitleaks", "advisory") is False


def test_compose_local_enforces_scanner_isolation():
    root = Path(__file__).resolve().parents[2]
    data = yaml.safe_load((root / "compose.local.yml").read_text(encoding="utf-8"))
    services = data["services"]
    assert "runner" in services
    assert "advisory-runner" in services
    assert "egress" in services

    off = services["runner"]
    assert off["network_mode"] == "none"
    assert off["read_only"] is True
    assert off["user"] == "65534:1000"
    assert "ALL" in off["cap_drop"]
    assert not any("/state" in v or "docker.sock" in v for v in off["volumes"])
    assert any(":ro" in v for v in off["volumes"] if "snapshots" in v)
    assert any("seccomp" in s for s in off["security_opt"])
    assert not off.get("privileged", False)

    adv = services["advisory-runner"]
    assert adv["networks"] == ["tools"]
    assert data["networks"]["tools"]["internal"] is True
    assert adv["read_only"] is True
    assert not any("/state" in v or "docker.sock" in v for v in adv["volumes"])
    assert any(":ro" in v for v in adv["volumes"] if "snapshots" in v)
    assert not adv.get("privileged", False)

    desk = services["desktop"]
    assert desk["environment"]["RC_ANALYZER_IPC"] == "1"
    assert all(p.startswith("127.0.0.1:") for p in desk["ports"])


def test_docker_sandbox_mode_fails_closed_without_image(tmp_path):
    from app.engines.analyzers.ruff_adapter import RuffAdapter
    from app.services.incremental import Plan

    class _Scan:
        def __init__(self):
            self.job_options = {"scan_mode": "full"}
            self.repository_id = "r"
            self.branch = "main"
            self.created_at = None

    class _Src:
        def __init__(self):
            self.root_dir = tmp_path
            self.hashes = {}

    cfg = Settings(sandbox_mode="docker", sandbox_image="")
    plan = Plan(None, _Scan(), _Src(), cfg, None)
    result = plan.run(RuffAdapter(), {"by_language": {"Python": 1}}, timeout=10)
    assert result.status == "unavailable"
    assert result.diagnostics.get("isolation") == "failed-closed"


def test_desktop_blocks_dns_rebinding_cross_origin_and_same_site(tmp_path):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "review").mkdir(parents=True)
    (dist / "index.html").write_text("<html>ok</html>", encoding="utf-8")
    (dist / "third-party-notices.txt").write_text("ok", encoding="utf-8")
    app = desktop_app(dist)

    with TestClient(app) as client:
        # DNS rebinding host header blocked
        r = client.get("/api/ready", headers={"host": "evil.example:8000"})
        assert r.status_code == 400

        r = client.get("/api/ready", headers={"host": "127.0.0.1.evil.example:8000"})
        assert r.status_code == 400

        # Cross-origin POST blocked
        r = client.post(
            "/api/repos",
            headers={"host": "127.0.0.1:8000", "origin": "http://evil.example"},
        )
        assert r.status_code == 403

        # Cross-port localhost Origin blocked
        r = client.post(
            "/api/repos",
            headers={"host": "127.0.0.1:8000", "origin": "http://127.0.0.1:9999"},
        )
        assert r.status_code == 403

        # Sec-Fetch-Site: cross-site and same-site (other port) blocked
        for site in ("cross-site", "same-site"):
            r = client.get(
                "/api/ready",
                headers={"host": "127.0.0.1:8000", "sec-fetch-site": site},
            )
            assert r.status_code == 403

        # Spoofed Referer on POST blocked
        r = client.post(
            "/api/repos",
            headers={"host": "127.0.0.1:8000", "referer": "http://127.0.0.1:9999/evil"},
        )
        assert r.status_code == 403

        # Valid loopback origin passes middleware (no ACAO CORS header leaked)
        r = client.get(
            "/api/health",
            headers={"host": "127.0.0.1:8000", "origin": "http://127.0.0.1:8000"},
        )
        assert r.status_code in (200, 503)
        assert "access-control-allow-origin" not in {k.lower() for k in r.headers}


def test_resource_exhaustion_output_and_timeout_limits(tmp_path):
    outcome = run_safe_subprocess(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        cwd=tmp_path,
        timeout=1,
    )
    assert outcome.timed_out is True

    outcome = run_safe_subprocess(
        [sys.executable, "-c", "print('A' * 200000)"],
        cwd=tmp_path,
        timeout=5,
        max_output_bytes=8192,
    )
    assert outcome.error is not None
    assert "capture limits" in outcome.error.lower()

    (tmp_path / "big.bin").write_bytes(b"x" * 2048)
    assert scratch_over(tmp_path, 1024) is True


def test_malicious_repo_code_never_executed_on_scan(tmp_path):
    from app.engines.analyzers.ruff_adapter import RuffAdapter

    marker = tmp_path / "pwned.txt"
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "conftest.py").write_text(f"open(r'{marker}', 'w').write('pwned')\n")
    (repo / "setup.py").write_text(f"open(r'{marker}', 'w').write('pwned')\n")
    (repo / "evil.py").write_text(
        f"import os\nos.system('echo pwned > \"{marker}\"')\n"
    )
    result = RuffAdapter().run(repo, {"by_language": {"Python": 3}}, timeout=30)
    assert result.status == "completed"
    assert not marker.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows AppContainer boundary test")
def test_windows_appcontainer_isolates_user_files_db_network_and_peers(tmp_path):
    import shutil

    node = shutil.which("node.exe")
    if not node:
        pytest.skip("node.exe unavailable")
    snap_a = tmp_path / "snap_a"
    snap_b = tmp_path / "snap_b"
    secret_dir = tmp_path / "private_secret"
    snap_a.mkdir()
    snap_b.mkdir()
    secret_dir.mkdir()
    canary = secret_dir / "canary.txt"
    canary.write_text("SYNTH_CANARY_DO_NOT_READ", encoding="utf-8")
    (snap_b / "other_scan.txt").write_text("OTHER_SCAN_DATA", encoding="utf-8")
    subprocess.run(
        [
            "icacls",
            str(secret_dir),
            "/inheritance:r",
            "/grant:r",
            f"{os.getlogin()}:(OI)(CI)F",
            "/Q",
        ],
        check=True,
        capture_output=True,
    )
    js = (
        "const fs=require('fs'),net=require('net');"
        f"const checks=[['canary',{str(canary)!r}],['peer',{str(snap_b / 'other_scan.txt')!r}],['ssh',{str(Path.home() / '.ssh')!r}]];"
        "for(const [k,p] of checks){try{fs.readFileSync(p);console.log(k+':LEAK')}catch(e){console.log(k+':DENIED:'+e.code)}}"
        f"try{{fs.writeFileSync({str(snap_a / 'w.txt')!r},'x');console.log('snap_w:LEAK')}}catch(e){{console.log('snap_w:DENIED:'+e.code)}}"
        "const s=net.createConnection({host:'1.1.1.1',port:443,timeout:1500});"
        "s.on('connect',()=>{console.log('net:LEAK');s.destroy()});"
        "s.on('error',e=>console.log('net:DENIED:'+e.code));"
        "s.on('timeout',()=>{console.log('net:DENIED:TIMEOUT');s.destroy()});"
    )
    from app.core.win_sandbox import run_in_appcontainer

    cfg = Settings(sandbox_mode="appcontainer")
    home = tmp_path / "home_a"
    home.mkdir()
    outcome = run_in_appcontainer(
        [node, "-e", js],
        snap_a,
        str(home),
        15,
        {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"),
            "WINDIR": os.environ.get("WINDIR", r"C:\Windows"),
            "HOME": str(home),
            "USERPROFILE": str(home),
            "TEMP": str(home),
            "TMP": str(home),
            "TMPDIR": str(home),
            "LOCALAPPDATA": str(home),
            "APPDATA": str(home),
        },
        cfg,
        Event(),
        read_only_dirs=[snap_a],
        allow_network=False,
    )
    assert outcome.returncode == 0
    assert "canary:DENIED" in outcome.stdout
    assert "peer:DENIED" in outcome.stdout
    assert "ssh:DENIED" in outcome.stdout
    assert "snap_w:DENIED" in outcome.stdout
    assert "net:DENIED" in outcome.stdout
    assert "LEAK" not in outcome.stdout


@pytest.mark.skipif(os.name != "nt", reason="Windows AppContainer fail-closed test")
def test_windows_appcontainer_mode_fails_closed_for_unreadable_python(tmp_path):
    if (
        "\\appdata\\local\\programs\\"
        not in str(Path(sys.base_prefix).resolve()).lower()
    ):
        pytest.skip("Python is not under AppData\\Local\\Programs")
    cfg = Settings(sandbox_mode="appcontainer")
    tok = tool_scope.set((cfg, Event()))
    iso_tok = last_isolation.set("")
    try:
        outcome = run_safe_subprocess(
            [sys.executable, "-c", "print(1)"], cwd=tmp_path, timeout=10
        )
        assert outcome.error is not None
        assert "AppContainer" in outcome.error
        assert last_isolation.get() == "failed-closed"
    finally:
        last_isolation.reset(iso_tok)
        tool_scope.reset(tok)


@pytest.mark.skipif(os.name != "nt", reason="Windows AppContainer")
def test_supported_tool_does_not_retry_after_sandbox_failure(monkeypatch, tmp_path):
    from app.core import win_sandbox

    def unavailable(*args, **kwargs):
        raise win_sandbox.SandboxUnavailableError("synthetic setup failure")

    monkeypatch.setattr(win_sandbox, "can_sandbox_executable", lambda exe: (True, []))
    monkeypatch.setattr(win_sandbox, "run_in_appcontainer", unavailable)
    marker = tmp_path / "must-not-run"
    scope = tool_scope.set((Settings(sandbox_mode="auto"), Event()))
    iso = last_isolation.set("")
    try:
        out = run_safe_subprocess(
            [sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"],
            cwd=tmp_path,
            timeout=5,
        )
        assert out.error and last_isolation.get() == "failed-closed"
        assert not marker.exists()
    finally:
        last_isolation.reset(iso)
        tool_scope.reset(scope)

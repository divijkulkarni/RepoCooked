"""Security tests for repository URL validation, SSRF checks, and path traversal."""

import zipfile
from pathlib import Path

import pytest

from app.core.config import Settings
from app.core.security import (
    SecurityValidationError,
    safe_resolve_child,
    validate_branch_name,
    validate_github_repo_url,
    validate_outbound_url,
)
from app.engines.ingestion import safe_extract_zip


def test_valid_github_urls():
    parsed = validate_github_repo_url("https://github.com/octocat/Hello-World.git")
    assert parsed.owner == "octocat"
    assert parsed.name == "Hello-World"
    assert parsed.canonical_url == "https://github.com/octocat/Hello-World"

    with_branch = validate_github_repo_url(
        "https://github.com/tiangolo/fastapi/tree/master"
    )
    assert with_branch.default_branch_hint == "master"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://github.com/owner/repo",
        "file:///etc/passwd",
        "https://evil.com/owner/repo",
        "https://user:pass@github.com/owner/repo",
        "https://github.com:8443/owner/repo",
        "https://github.com/owner/repo?token=abc",
        "https://github.com/owner/../admin",
        "https://127.0.0.1/owner/repo",
        "https://github.com/only-owner",
        "https://github.com/owner/repo/issues/1",
    ],
)
def test_rejects_unsafe_urls(bad_url: str):
    with pytest.raises(SecurityValidationError):
        validate_github_repo_url(bad_url)


def test_outbound_ssrf_blocks_non_allowlisted_and_ip():
    with pytest.raises(SecurityValidationError):
        validate_outbound_url(
            "https://169.254.169.254/latest/meta-data/",
            {"api.github.com"},
            resolve_dns=False,
        )
    with pytest.raises(SecurityValidationError):
        validate_outbound_url(
            "https://example.com/archive.zip", {"api.github.com"}, resolve_dns=False
        )
    with pytest.raises(SecurityValidationError):
        validate_outbound_url(
            "http://api.github.com/repos/a/b", {"api.github.com"}, resolve_dns=False
        )


def test_branch_validation_blocks_injection():
    assert validate_branch_name("main") == "main"
    assert validate_branch_name("release/1.2.0") == "release/1.2.0"
    with pytest.raises(SecurityValidationError):
        validate_branch_name("--upload-pack=evil")
    with pytest.raises(SecurityValidationError):
        validate_branch_name("feat/../main")


def test_safe_resolve_child_blocks_traversal(tmp_path: Path):
    base = tmp_path / "repo"
    base.mkdir()
    ok = safe_resolve_child(base, "src/app.py")
    assert str(ok).startswith(str(base.resolve()))
    with pytest.raises(SecurityValidationError):
        safe_resolve_child(base, "../../etc/passwd")
    with pytest.raises(SecurityValidationError):
        safe_resolve_child(base, "/abs/path.py")
    with pytest.raises(SecurityValidationError):
        safe_resolve_child(base, "C:/Windows/System32/cmd.exe")


def test_safe_extract_zip_blocks_zip_slip_and_skips_excluded_dirs(tmp_path: Path):
    cfg = Settings()
    zip_path = tmp_path / "evil.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("owner-repo-abc1234/src/main.py", "print('ok')\n")
        zf.writestr("owner-repo-abc1234/node_modules/pkg/index.js", "module.exports={}")
        zf.writestr("owner-repo-abc1234/../../escape.txt", "pwned")

    with pytest.raises(SecurityValidationError):
        safe_extract_zip(zip_path, tmp_path / "out", cfg)

    clean_zip = tmp_path / "clean.zip"
    with zipfile.ZipFile(clean_zip, "w") as zf:
        zf.writestr("owner-repo-abc1234/src/main.py", "print('ok')\n")
        zf.writestr("owner-repo-abc1234/node_modules/pkg/index.js", "ignored")
        zf.writestr("owner-repo-abc1234/.git/config", "ignored")
        zf.writestr("owner-repo-abc1234/image.png", b"\x89PNG\r\n")

    files, _bytes, skipped, _reasons = safe_extract_zip(
        clean_zip, tmp_path / "clean_out", cfg
    )
    assert files == ["src/main.py"]
    assert skipped == 3

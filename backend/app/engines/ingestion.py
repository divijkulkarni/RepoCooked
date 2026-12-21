"""Safe repository ingestion engine with SSRF, zip-slip, size, and exclusion controls.

Never executes repository code or runs dependency installation scripts.
"""

from __future__ import annotations

import logging
import os
import shutil
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from app.core.config import Settings, get_settings
from app.core.security import (
    ParsedGitHubRepo,
    SecurityValidationError,
    safe_resolve_child,
    validate_branch_name,
    validate_github_repo_url,
    validate_outbound_url,
)

logger = logging.getLogger(__name__)

# Directories always excluded during extraction/traversal
EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "venv",
        ".venv",
        "env",
        ".env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        "dist",
        "build",
        "target",
        "out",
        ".next",
        ".nuxt",
        "coverage",
        ".idea",
        ".vscode",
        ".gradle",
        "bin",
        "obj",
    }
)

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svgz",
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".whl",
        ".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".a", ".class", ".pyc", ".pyo",
        ".mp3", ".mp4", ".wav", ".avi", ".mov", ".mkv", ".flac",
        ".ttf", ".otf", ".woff", ".woff2", ".eot",
        ".db", ".sqlite", ".sqlite3", ".pkl", ".pickle", ".pt", ".onnx", ".h5",
    }
)


@dataclass
class IngestedRepository:
    """Result of safely ingesting a repository into an ephemeral temp directory."""

    root_dir: Path
    owner: str
    name: str
    canonical_url: str
    branch: str
    default_branch: str | None = None
    commit_sha: str | None = None
    file_paths: list[str] = field(default_factory=list)  # POSIX relative paths
    total_bytes: int = 0
    skipped_files: int = 0
    skipped_reasons: dict[str, int] = field(default_factory=dict)
    is_temp: bool = True

    def cleanup(self) -> None:
        """Delete temporary repository directory safely."""
        if self.is_temp and self.root_dir.exists():
            shutil.rmtree(self.root_dir, ignore_errors=True)


def _should_skip_relative_path(rel_parts: tuple[str, ...]) -> str | None:
    if not rel_parts:
        return "empty"
    for part in rel_parts[:-1]:
        if part in EXCLUDED_DIRS:
            return "excluded_dir"
    filename = rel_parts[-1]
    if filename in EXCLUDED_DIRS:
        return "excluded_dir"
    ext = Path(filename).suffix.lower()
    if ext in BINARY_EXTENSIONS:
        return "binary_extension"
    return None


def _is_likely_binary(data: bytes) -> bool:
    if not data:
        return False
    return b"\x00" in data[:4096]


def _record_skip(reasons: dict[str, int], reason: str) -> None:
    reasons[reason] = reasons.get(reason, 0) + 1


def _follow_safe_get(
    client: httpx.Client,
    url: str,
    allowed_hosts: set[str],
    headers: dict[str, str],
    max_redirects: int = 5,
    stream: bool = False,
) -> httpx.Response:
    """Perform HTTPS GET with manual redirect validation against SSRF/host allowlist."""
    current_url = url
    for _ in range(max_redirects + 1):
        # Only the internal runner delegates DNS to the pinned CONNECT relay.
        relay = (os.getenv("RC_ISOLATED") == "1" and
                 os.getenv("HTTPS_PROXY") == "http://egress:3128")
        validate_outbound_url(current_url, allowed_hosts=allowed_hosts, resolve_dns=not relay)
        if stream:
            req = client.build_request("GET", current_url, headers=headers)
            resp = client.send(req, stream=True)
        else:
            resp = client.get(current_url, headers=headers, follow_redirects=False)

        if resp.is_redirect and resp.headers.get("location"):
            location = resp.headers["location"]
            resp.close()
            if not location.startswith("https://"):
                raise SecurityValidationError("Blocked redirect to non-HTTPS URL.")
            if urlsplit(location).netloc != urlsplit(current_url).netloc:
                headers = {k: v for k, v in headers.items() if k.lower() != "authorization"}
            current_url = location
            continue
        return resp
    raise SecurityValidationError("Too many redirects while fetching repository.")


def fetch_github_metadata(parsed: ParsedGitHubRepo, settings: Settings) -> tuple[str, bool]:
    """Fetch default branch & privacy check from GitHub REST API safely."""
    api_url = f"https://api.github.com/repos/{parsed.owner}/{parsed.name}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "CodeGuard-AI-MVP/0.1",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"

    with httpx.Client(timeout=httpx.Timeout(settings.download_timeout_seconds), verify=True) as client:
        resp = _follow_safe_get(client, api_url, settings.allowed_download_host_set, headers, stream=False)
        if resp.status_code == 404:
            raise SecurityValidationError("Repository not found or is private (only public repos supported in MVP).")
        if resp.status_code == 429 or (resp.status_code == 403 and resp.headers.get("x-ratelimit-remaining") == "0"):
            raise SecurityValidationError("GitHub request limit reached. Retry after the reset.")
        if resp.status_code == 403:
            raise SecurityValidationError(
                "GitHub denied access to repository metadata."
            )
        if resp.status_code >= 400:
            raise SecurityValidationError(f"GitHub API returned HTTP {resp.status_code}.")
        try:
            payload = resp.json()
        except ValueError as exc:
            raise SecurityValidationError("Invalid GitHub repository metadata.") from exc
        if not isinstance(payload, dict):
            raise SecurityValidationError("Invalid GitHub repository metadata.")
        if payload.get("private"):
            return "", True
        raw = payload.get("default_branch")
        default = validate_branch_name(raw) if isinstance(raw, str) else None
        if not default:
            raise SecurityValidationError("GitHub did not provide a default branch.")
        return default, False


def safe_extract_zip(zip_path: Path, dest_dir: Path, settings: Settings) -> tuple[list[str], int, int, dict[str, int]]:
    """Safely extract a GitHub zipball enforcing path traversal, symlink, file count, and size caps."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    file_paths: list[str] = []
    total_bytes = 0
    skipped_files = 0
    skipped_reasons: dict[str, int] = {}

    with zipfile.ZipFile(zip_path, "r") as zf:
        members = zf.infolist()
        for info in members:
            raw_name = info.filename.replace("\\", "/")
            if raw_name.startswith("/") or ":" in raw_name:
                raise SecurityValidationError("Archive path must be relative and portable.")
            if not raw_name or raw_name.endswith("/"):
                continue

            # Reject Unix symlinks inside archives (mode S_IFLNK = 0o120000)
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == 0o120000:
                skipped_files += 1
                _record_skip(skipped_reasons, "symlink")
                continue

            # GitHub zipballs wrap files in a single top-level "<owner>-<repo>-<sha>/" folder
            parts = [p for p in raw_name.split("/") if p]
            if any(p in (".", "..") for p in parts):
                raise SecurityValidationError(f"Archive contains unsafe path segment: {raw_name!r}")
            if len(parts) <= 1:
                continue
            rel_parts = tuple(parts[1:])

            skip_reason = _should_skip_relative_path(rel_parts)
            if skip_reason:
                skipped_files += 1
                _record_skip(skipped_reasons, skip_reason)
                continue

            if info.file_size > settings.max_file_bytes:
                skipped_files += 1
                _record_skip(skipped_reasons, "oversized_file")
                continue

            if len(file_paths) >= settings.max_files:
                skipped_files += 1
                _record_skip(skipped_reasons, "max_files_limit")
                continue

            if total_bytes + info.file_size > settings.max_extracted_bytes:
                skipped_files += 1
                _record_skip(skipped_reasons, "max_extracted_bytes_limit")
                continue

            rel_posix = "/".join(rel_parts)
            target_path = safe_resolve_child(dest_dir, rel_posix)

            # Read capped bytes (guard against spoofed zip header sizes / zip bombs)
            with zf.open(info, "r") as src:
                chunk_limit = settings.max_file_bytes + 1
                data = src.read(chunk_limit)
            if len(data) > settings.max_file_bytes:
                skipped_files += 1
                _record_skip(skipped_reasons, "oversized_file")
                continue
            if total_bytes + len(data) > settings.max_extracted_bytes:
                skipped_files += 1
                _record_skip(skipped_reasons, "max_extracted_bytes_limit")
                continue
            if _is_likely_binary(data):
                skipped_files += 1
                _record_skip(skipped_reasons, "binary_content")
                continue

            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_bytes(data)
            total_bytes += len(data)
            file_paths.append(rel_posix)

    return sorted(file_paths), total_bytes, skipped_files, skipped_reasons


def ingest_github_repository(
    url: str,
    branch: str | None = None,
    settings: Settings | None = None,
) -> IngestedRepository:
    """Safely download and extract a public GitHub repository into a temp directory."""
    cfg = settings or get_settings()
    parsed = validate_github_repo_url(url, allowed_hosts=cfg.allowed_github_host_set)
    requested_branch = validate_branch_name(branch) or parsed.default_branch_hint

    default_branch, is_private = fetch_github_metadata(parsed, cfg)
    if is_private:
        raise SecurityValidationError("Private repositories are not yet supported in this MVP.")
    target_branch = requested_branch or default_branch

    zipball_url = f"https://api.github.com/repos/{parsed.owner}/{parsed.name}/zipball/{target_branch}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "CodeGuard-AI-MVP/0.1",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if cfg.github_token:
        headers["Authorization"] = f"Bearer {cfg.github_token}"

    temp_root = Path(tempfile.mkdtemp(prefix="codeguard_repo_"))
    archive_path = temp_root / "repo.zip"
    extract_dir = temp_root / "src"

    try:
        logger.info("Downloading repository archive for %s/%s@%s", parsed.owner, parsed.name, target_branch)
        downloaded = 0
        with httpx.Client(timeout=httpx.Timeout(cfg.download_timeout_seconds), verify=True) as client:
            resp = _follow_safe_get(
                client, zipball_url, cfg.allowed_download_host_set, headers, stream=True
            )
            try:
                if resp.status_code == 404:
                    raise SecurityValidationError(
                        f"Cannot find branch '{target_branch}' or its archive. Check the branch spelling."
                        if requested_branch else f"Default branch '{target_branch}' has no available archive."
                    )
                if resp.status_code == 429:
                    raise SecurityValidationError("GitHub archive request limit reached.")
                if resp.status_code >= 400:
                    raise SecurityValidationError(f"Failed to download archive (HTTP {resp.status_code}).")
                with archive_path.open("wb") as out:
                    for chunk in resp.iter_bytes(chunk_size=65536):
                        downloaded += len(chunk)
                        if downloaded > cfg.max_archive_bytes:
                            raise SecurityValidationError(
                                f"Repository archive exceeds limit ({cfg.max_archive_bytes // (1024 * 1024)} MB)."
                            )
                        out.write(chunk)
            finally:
                resp.close()

        # Infer commit SHA if present in first zip directory entry
        commit_sha: str | None = None
        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                names = zf.namelist()
                if names:
                    top = names[0].split("/")[0]
                    if "-" in top:
                        candidate = top.rsplit("-", 1)[-1]
                        if len(candidate) >= 7:
                            commit_sha = candidate[:40]
        except zipfile.BadZipFile as exc:
            raise SecurityValidationError("Downloaded file is not a valid ZIP archive.") from exc

        file_paths, total_bytes, skipped, reasons = safe_extract_zip(archive_path, extract_dir, cfg)
        archive_path.unlink(missing_ok=True)

        return IngestedRepository(
            root_dir=extract_dir,
            owner=parsed.owner,
            name=parsed.name,
            canonical_url=parsed.canonical_url,
            branch=target_branch,
            default_branch=default_branch,
            commit_sha=commit_sha,
            file_paths=file_paths,
            total_bytes=total_bytes,
            skipped_files=skipped,
            skipped_reasons=reasons,
            is_temp=True,
        )
    except Exception:
        shutil.rmtree(temp_root, ignore_errors=True)
        raise


def ingest_local_sample(sample_name: str, settings: Settings | None = None) -> IngestedRepository:
    """Safely copy an allowlisted sample repository into an isolated temp directory for scanning."""
    cfg = settings or get_settings()
    if not cfg.allow_local_samples:
        raise SecurityValidationError("Local sample scanning is disabled by server configuration.")

    clean_name = (sample_name or "").strip()
    if not clean_name or "/" in clean_name or "\\" in clean_name or ".." in clean_name:
        raise SecurityValidationError("Invalid sample repository name.")

    samples_root = cfg.samples_dir.resolve()
    sample_dir = safe_resolve_child(samples_root, clean_name)
    if not sample_dir.is_dir():
        raise SecurityValidationError(f"Sample repository '{clean_name}' does not exist.")

    temp_root = Path(tempfile.mkdtemp(prefix="codeguard_sample_"))
    extract_dir = temp_root / "src"
    extract_dir.mkdir(parents=True, exist_ok=True)

    file_paths: list[str] = []
    total_bytes = 0
    skipped = 0
    reasons: dict[str, int] = {}

    try:
        for path in sorted(sample_dir.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            rel = path.relative_to(sample_dir)
            skip_reason = _should_skip_relative_path(rel.parts)
            if skip_reason:
                skipped += 1
                _record_skip(reasons, skip_reason)
                continue
            size = path.stat().st_size
            if size > cfg.max_file_bytes:
                skipped += 1
                _record_skip(reasons, "oversized_file")
                continue
            if len(file_paths) >= cfg.max_files:
                skipped += 1
                _record_skip(reasons, "max_files_limit")
                continue
            if total_bytes + size > cfg.max_extracted_bytes:
                skipped += 1
                _record_skip(reasons, "max_extracted_bytes_limit")
                continue
            data = path.read_bytes()
            if _is_likely_binary(data):
                skipped += 1
                _record_skip(reasons, "binary_content")
                continue
            rel_posix = rel.as_posix()
            target = safe_resolve_child(extract_dir, rel_posix)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            file_paths.append(rel_posix)
            total_bytes += len(data)

        return IngestedRepository(
            root_dir=extract_dir,
            owner="codeguard-samples",
            name=clean_name,
            canonical_url=f"sample://{clean_name}",
            branch="main",
            commit_sha=None,
            file_paths=file_paths,
            total_bytes=total_bytes,
            skipped_files=skipped,
            skipped_reasons=reasons,
            is_temp=True,
        )
    except Exception:
        shutil.rmtree(temp_root, ignore_errors=True)
        raise


def cleanup_ingested(repo: IngestedRepository | None) -> None:
    """Cleanup temp directory parent created by ingestion."""
    if repo is None or not repo.is_temp:
        return
    # Both ingest functions place extracted source at <temp_root>/src
    parent = repo.root_dir.parent
    if parent.name.startswith(("codeguard_repo_", "codeguard_sample_")):
        shutil.rmtree(parent, ignore_errors=True)
    else:
        repo.cleanup()

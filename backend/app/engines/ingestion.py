"""Safe repository ingestion engine with SSRF, zip-slip, size, and exclusion controls.

Never executes repository code or runs dependency installation scripts.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import stat
import tempfile
import zipfile
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from app.core.config import Settings, get_settings
from app.core.limits import scan_workspace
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
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".webp",
        ".svgz",
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".jar",
        ".war",
        ".whl",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bin",
        ".o",
        ".a",
        ".class",
        ".pyc",
        ".pyo",
        ".mp3",
        ".mp4",
        ".wav",
        ".avi",
        ".mov",
        ".mkv",
        ".flac",
        ".ttf",
        ".otf",
        ".woff",
        ".woff2",
        ".eot",
        ".db",
        ".sqlite",
        ".sqlite3",
        ".pkl",
        ".pickle",
        ".pt",
        ".onnx",
        ".h5",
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
    hashes: dict[str, str] = field(default_factory=dict)
    measurements: dict = field(default_factory=dict)
    source_types: dict = field(default_factory=dict)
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
    if filename.lower() in {
        ".bandit",
        ".semgrepignore",
        ".gitleaksignore",
        ".gitleaks.toml",
    }:
        return "untrusted_analyzer_config"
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
        validate_outbound_url(
            current_url, allowed_hosts=allowed_hosts, resolve_dns=True
        )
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
                headers = {
                    k: v for k, v in headers.items() if k.lower() != "authorization"
                }
            current_url = location
            continue
        return resp
    raise SecurityValidationError("Too many redirects while fetching repository.")


def fetch_github_metadata(
    parsed: ParsedGitHubRepo, settings: Settings
) -> tuple[str, bool]:
    """Fetch default branch & privacy check from GitHub REST API safely."""
    api_url = f"https://api.github.com/repos/{parsed.owner}/{parsed.name}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "CodeGuard-AI-MVP/0.1",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"

    with httpx.Client(
        timeout=httpx.Timeout(settings.download_timeout_seconds),
        verify=True,
        trust_env=False,
    ) as client:
        resp = _follow_safe_get(
            client, api_url, settings.allowed_download_host_set, headers, stream=False
        )
        if resp.status_code == 404:
            raise SecurityValidationError(
                "Repository not found or inaccessible. Check GitHub App access."
            )
        if resp.status_code == 429 or (
            resp.status_code == 403 and resp.headers.get("x-ratelimit-remaining") == "0"
        ):
            raise SecurityValidationError(
                "GitHub request limit reached. Retry after the reset."
            )
        if resp.status_code == 403:
            raise SecurityValidationError(
                "GitHub denied access to repository metadata."
            )
        if resp.status_code >= 400:
            raise SecurityValidationError(
                f"GitHub API returned HTTP {resp.status_code}."
            )
        try:
            payload = resp.json()
        except ValueError as exc:
            raise SecurityValidationError(
                "Invalid GitHub repository metadata."
            ) from exc
        if not isinstance(payload, dict):
            raise SecurityValidationError("Invalid GitHub repository metadata.")
        raw = payload.get("default_branch")
        if payload.get("private"):
            return (
                validate_branch_name(raw) or "" if isinstance(raw, str) else ""
            ), True
        default = validate_branch_name(raw) if isinstance(raw, str) else None
        if not default:
            raise SecurityValidationError("GitHub did not provide a default branch.")
        return default, False


def _record_file(rel, data, hashes, measurements, source_types):
    from app.intelligence.language_detector import EXTENSION_MAP
    from app.intelligence.origins import classify

    if hashes is not None:
        hashes[rel] = hashlib.sha256(data).hexdigest()
    if measurements is not None:
        loc = 0
        if EXTENSION_MAP.get(Path(rel).suffix.lower(), ("", False))[1]:
            loc = sum(
                1 for line in data.decode("utf8", "ignore").splitlines() if line.strip()
            )
        measurements[rel] = (len(data), loc)
    if source_types is not None:
        source_types[rel] = classify(rel, data[:8192].decode("utf8", "ignore"))


def _make_ipc_readable(root: Path) -> None:
    """When snapshots are mounted read-only into an unprivileged runner container,
    make only the extracted snapshot tree group-readable (0o750 dirs / 0o640 files)."""
    if os.getenv("RC_ANALYZER_IPC") != "1" or os.name == "nt":
        return
    for parent in (root.parent, root):
        try:
            os.chmod(parent, 0o750)
        except OSError:
            pass
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for d in dirnames:
            try:
                os.chmod(os.path.join(dirpath, d), 0o750)
            except OSError:
                pass
        for f in filenames:
            try:
                os.chmod(os.path.join(dirpath, f), 0o640)
            except OSError:
                pass


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    settings: Settings,
    hashes=None,
    measurements=None,
    source_types=None,
    *,
    prioritize_headers=False,
    strip_root=True,
) -> tuple[list[str], int, int, dict[str, int]]:
    """Safely extract a GitHub zipball enforcing path traversal, symlink, file count, and size caps."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    file_paths: list[str] = []
    total_bytes = 0
    skipped_files = 0
    skipped_reasons: dict[str, int] = {}

    with zipfile.ZipFile(zip_path, "r") as zf:
        members = zf.infolist()
        if len(members) > max(20000, settings.max_files * 8):
            raise SecurityValidationError("Archive entry budget exceeded.")
        if prioritize_headers and len(members) > settings.max_files:
            # Stable order within each tier. Same path and extraction checks below.
            def tier(member):
                parts = member.filename.lower().split("/")
                name = parts[-1]
                if name.endswith((".h", ".hpp")) and len(parts) <= 5:
                    return 0 if name.startswith(("sig", "kem", "oqs", "crypto")) else 1
                return 2

            members.sort(key=tier)
        seen = set()
        for info in members:
            raw_name = info.filename.replace("\\", "/")
            if raw_name.startswith("/") or ":" in raw_name:
                raise SecurityValidationError(
                    "Archive path must be relative and portable."
                )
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
            if any(p in (".", "..") or any(ord(c) < 32 for c in p) for p in parts):
                raise SecurityValidationError(
                    f"Archive contains unsafe path segment: {raw_name!r}"
                )
            if strip_root and len(parts) <= 1:
                continue
            rel_parts = tuple(parts[1:] if strip_root else parts)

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
            if len(rel_posix) > 500 or len(rel_parts) > 80:
                raise SecurityValidationError(
                    "Archive path exceeds supported length or depth."
                )
            if rel_posix.casefold() in seen or any(
                part.endswith((" ", "."))
                or (os.name == "nt" and Path(part).is_reserved())
                for part in rel_parts
            ):
                raise SecurityValidationError("Duplicate or non-portable archive path.")
            seen.add(rel_posix.casefold())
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

            if target_path.exists():
                raise SecurityValidationError("Archive path collision.")
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_bytes(data)
            total_bytes += len(data)
            _record_file(rel_posix, data, hashes, measurements, source_types)
            file_paths.append(rel_posix)

    return sorted(file_paths), total_bytes, skipped_files, skipped_reasons


def public_pr_head(parsed, number, cfg):
    if type(number) is not int or not 1 <= number <= 2147483647:
        raise SecurityValidationError("Invalid PR number.")
    url = f"https://api.github.com/repos/{parsed.owner}/{parsed.name}/pulls/{number}"
    with httpx.Client(timeout=cfg.download_timeout_seconds, trust_env=False) as client:
        response = _follow_safe_get(
            client, url, {"api.github.com"}, {"Accept": "application/vnd.github+json"}
        )
        if response.status_code != 200:
            raise SecurityValidationError(
                f"Public PR lookup returned HTTP {response.status_code}."
            )
        try:
            sha = response.json()["head"]["sha"]
        except (ValueError, KeyError, TypeError):
            sha = None
        if not isinstance(sha, str) or not re.fullmatch("[0-9a-f]{40}", sha):
            raise SecurityValidationError("Invalid PR head metadata.")
        return sha


def ingest_github_repository(
    url: str,
    branch: str | None = None,
    settings: Settings | None = None,
    *,
    installation: bool = False,
    public_pr: int | None = None,
    prioritize_headers=False,
) -> IngestedRepository:
    """Safely download and extract a GitHub repository into a temp directory."""
    cfg = settings or get_settings()
    parsed = validate_github_repo_url(url, allowed_hosts=cfg.allowed_github_host_set)
    requested_branch = validate_branch_name(branch) or parsed.default_branch_hint

    default_branch, is_private = fetch_github_metadata(parsed, cfg)
    if is_private and not (installation and cfg.github_token and requested_branch):
        raise SecurityValidationError("Private repositories require GitHub App access.")
    target_branch = (
        public_pr_head(parsed, public_pr, cfg)
        if public_pr
        else requested_branch or default_branch
    )

    zipball_url = f"https://api.github.com/repos/{parsed.owner}/{parsed.name}/zipball/{target_branch}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "CodeGuard-AI-MVP/0.1",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if cfg.github_token:
        headers["Authorization"] = f"Bearer {cfg.github_token}"

    temp_root = Path(
        tempfile.mkdtemp(dir=scan_workspace.get(), prefix="codeguard_repo_")
    )
    archive_path = temp_root / "repo.zip"
    extract_dir = temp_root / "src"

    try:
        logger.info(
            "Downloading repository archive for %s/%s@%s",
            parsed.owner,
            parsed.name,
            target_branch,
        )
        downloaded = 0
        with httpx.Client(
            timeout=httpx.Timeout(cfg.download_timeout_seconds),
            verify=True,
            trust_env=False,
        ) as client:
            resp = _follow_safe_get(
                client, zipball_url, cfg.allowed_download_host_set, headers, stream=True
            )
            try:
                if resp.status_code == 404:
                    raise SecurityValidationError(
                        f"Cannot find branch '{target_branch}' or its archive. Check the branch spelling."
                        if requested_branch
                        else f"Default branch '{target_branch}' has no available archive."
                    )
                if resp.status_code == 429:
                    raise SecurityValidationError(
                        "GitHub archive request limit reached."
                    )
                if resp.status_code >= 400:
                    raise SecurityValidationError(
                        f"Failed to download archive (HTTP {resp.status_code})."
                    )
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

        # Check the directory before allocating the ZipInfo list.
        from app.engines.uploads import check_directory

        check_directory(archive_path, cfg, github=True)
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
            raise SecurityValidationError(
                "Downloaded file is not a valid ZIP archive."
            ) from exc

        if public_pr:
            if not commit_sha or not target_branch.startswith(commit_sha):
                raise SecurityValidationError("PR archive commit mismatch.")
            commit_sha = target_branch
            target_branch = f"refs/pull/{public_pr}/head"
        hashes, measurements, source_types = {}, {}, {}
        file_paths, total_bytes, skipped, reasons = safe_extract_zip(
            archive_path,
            extract_dir,
            cfg,
            hashes,
            measurements,
            source_types,
            prioritize_headers=prioritize_headers,
        )
        archive_path.unlink(missing_ok=True)

        _make_ipc_readable(extract_dir)
        return IngestedRepository(
            root_dir=extract_dir,
            owner=parsed.owner,
            name=parsed.name,
            canonical_url=parsed.canonical_url,
            branch=target_branch,
            default_branch=default_branch,
            commit_sha=commit_sha,
            file_paths=file_paths,
            hashes=hashes,
            measurements=measurements,
            source_types=source_types,
            total_bytes=total_bytes,
            skipped_files=skipped,
            skipped_reasons=reasons,
            is_temp=True,
        )
    except Exception:
        shutil.rmtree(temp_root, ignore_errors=True)
        raise


def _local_files(root, max_files):
    """Prune before descent. Never traverse a Windows junction."""
    budget = max(20000, max_files * 8)

    def fail(exc):
        raise SecurityValidationError("Unreadable input directory.") from exc

    for folder, dirs, names in os.walk(root, followlinks=False, onerror=fail):
        budget -= len(dirs) + len(names)
        if budget < 0 or len(Path(folder).relative_to(root).parts) > 80:
            raise SecurityValidationError("Directory traversal budget exceeded.")

        def allowed(name, folder=folder):
            path = Path(folder, name)
            return (
                name not in EXCLUDED_DIRS
                and name != ".local"
                and not (
                    path.is_symlink()
                    or getattr(path, "is_junction", lambda: False)()
                    or getattr(path.lstat(), "st_file_attributes", 0) & 1024
                )
            )

        dirs[:] = sorted(d for d in dirs if allowed(d))
        for name in sorted(names):
            if name.startswith(".env.") and not name.endswith(".example"):
                continue
            yield Path(folder, name)


def ingest_local_sample(
    sample_name: str, settings: Settings | None = None
) -> IngestedRepository:
    """Safely copy an allowlisted sample repository into an isolated temp directory for scanning."""
    cfg = settings or get_settings()
    if not cfg.allow_local_samples:
        raise SecurityValidationError(
            "Local sample scanning is disabled by server configuration."
        )

    clean_name = (sample_name or "").strip()
    if (
        not clean_name
        or clean_name.startswith(".")
        or "/" in clean_name
        or "\\" in clean_name
        or ".." in clean_name
    ):
        raise SecurityValidationError("Invalid sample repository name.")

    samples_root = cfg.samples_dir.resolve()
    entry = samples_root / clean_name
    if entry.is_symlink() or getattr(entry, "is_junction", lambda: False)():
        raise SecurityValidationError("Linked samples are not allowed.")
    sample_dir = safe_resolve_child(samples_root, clean_name)
    if not sample_dir.is_dir():
        raise SecurityValidationError(
            f"Sample repository '{clean_name}' does not exist."
        )

    temp_root = Path(
        tempfile.mkdtemp(dir=scan_workspace.get(), prefix="codeguard_sample_")
    )
    extract_dir = temp_root / "src"
    extract_dir.mkdir(parents=True, exist_ok=True)

    file_paths: list[str] = []
    total_bytes = 0
    skipped = 0
    hashes, measurements, source_types = {}, {}, {}
    created = {extract_dir}
    root_depth = len(sample_dir.parts)
    excludes = cfg.local_excludes
    reasons: dict[str, int] = {}

    try:
        for path in _local_files(sample_dir, cfg.max_files):
            metadata = path.lstat()
            if (
                not stat.S_ISREG(metadata.st_mode)
                or getattr(metadata, "st_file_attributes", 0) & 1024
            ):
                continue
            if not path.resolve().is_relative_to(sample_dir):
                raise SecurityValidationError(
                    "Sample path leaves its allowed directory."
                )
            # os.walk yields descendants of sample_dir. The resolved containment
            # check above still runs on every file before opening it.
            parts = path.parts[root_depth:]
            rel_posix = "/".join(parts)
            if excludes and any(
                fnmatchcase(rel_posix, pattern) for pattern in excludes
            ):
                _record_skip(reasons, "configured_exclusion")
                skipped += 1
                continue
            skip_reason = _should_skip_relative_path(parts)
            if skip_reason:
                skipped += 1
                _record_skip(reasons, skip_reason)
                continue
            size = metadata.st_size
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
            with path.open("rb") as stream:
                # The metadata size already passed the file cap. One extra byte
                # detects growth without allocating a full-size buffer for tiny files.
                data = stream.read(size + 1)
            if len(data) != size or total_bytes + len(data) > cfg.max_extracted_bytes:
                raise SecurityValidationError("Sample changed during import.")
            if _is_likely_binary(data):
                skipped += 1
                _record_skip(reasons, "binary_content")
                continue
            # Components are produced by the directory walk.
            # This destination is a fresh tree with no links or analyzer processes.
            if (
                len(parts) > 80
                or len(rel_posix) > 500
                or "\\" in rel_posix
                or ":" in rel_posix
                or ".." in parts
            ):
                raise SecurityValidationError("Unsupported sample path.")
            target = extract_dir.joinpath(*parts)
            if len(parts) > 1:
                parent = target.parent
                if parent not in created:
                    parent.mkdir(parents=True, exist_ok=True)
                    created.add(parent)
            with target.open("xb") as stream:
                stream.write(data)
            _record_file(rel_posix, data, hashes, measurements, source_types)
            file_paths.append(rel_posix)
            total_bytes += len(data)

        _make_ipc_readable(extract_dir)
        return IngestedRepository(
            root_dir=extract_dir,
            owner="codeguard-samples",
            name=clean_name,
            canonical_url=f"sample://{clean_name}",
            branch="main",
            commit_sha=None,
            file_paths=file_paths,
            hashes=hashes,
            measurements=measurements,
            source_types=source_types,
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

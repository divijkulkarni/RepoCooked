"""Security utilities: URL/SSRF validation, path safety, secret redaction, safe subprocesses."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import signal
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path
from collections.abc import Sequence
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# Valid GitHub owner and repository segment characters
_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,120}$")

# Secret value patterns for defensive redaction (applied before DB storage, reports, logs, and AI prompts)
_SECRET_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"gsk_[a-zA-Z0-9_-]{16,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,255}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bASIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{30,45}\b"),
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9\-_]{20,200}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,100}\b"),
    re.compile(r"\bEYJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    re.compile(r"(?i)(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s'\"`]+:[^\s'\"`@]+@[^\s'\"`]+"),
    re.compile(r"\bCODEGUARD_SYNTH_SECRET_[A-Za-z0-9_\-]+\b"),
]

_ENV_DENYLIST_SUBSTRINGS = (
    "API_KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PRIVATE_KEY",
    "DATABASE_URL",
    "CREDENTIAL",
    "AUTH",
)


class SecurityValidationError(ValueError):
    """Raised when input violates repository, SSRF, or path-traversal policy."""


@dataclass(frozen=True)
class ParsedGitHubRepo:
    """Validated GitHub repository metadata."""

    owner: str
    name: str
    canonical_url: str
    default_branch_hint: str | None = None


def validate_branch_name(branch: str | None) -> str | None:
    """Validate an optional Git ref/branch name."""
    if branch is None:
        return None
    cleaned = branch.strip()
    if not cleaned:
        return None
    if ".." in cleaned or cleaned.startswith(("/", "-")) or cleaned.endswith("/"):
        raise SecurityValidationError("Invalid branch name.")
    if not _BRANCH_RE.match(cleaned):
        raise SecurityValidationError("Branch name contains disallowed characters.")
    return cleaned


def validate_github_repo_url(url: str, allowed_hosts: set[str] | None = None) -> ParsedGitHubRepo:
    """Validate and canonicalize a public GitHub repository URL.

    Rejects non-HTTPS schemes, embedded credentials, non-allowlisted hosts,
    IP literals, query/fragment tricks, and path traversal segments.
    """
    if not url or not isinstance(url, str):
        raise SecurityValidationError("Repository URL is required.")

    raw = url.strip()
    if len(raw) > 512:
        raise SecurityValidationError("Repository URL is too long.")
    if any(ch in raw for ch in ("\r", "\n", "\x00", "\\")):
        raise SecurityValidationError("Repository URL contains control characters.")

    try:
        parsed = urlparse(raw)
        port = parsed.port
    except ValueError as exc:
        raise SecurityValidationError("Invalid repository address or port.") from exc
    if parsed.scheme.lower() != "https":
        raise SecurityValidationError("Only HTTPS GitHub repository URLs are permitted.")
    if parsed.username or parsed.password:
        raise SecurityValidationError("Repository URL must not include embedded credentials.")
    if parsed.query or parsed.fragment:
        raise SecurityValidationError("Repository URL must not include query strings or fragments.")
    if port not in (None, 443):
        raise SecurityValidationError("Only standard HTTPS port 443 is allowed.")

    host = (parsed.hostname or "").lower()
    allowed = allowed_hosts or {"github.com"}
    if host not in allowed:
        raise SecurityValidationError(f"Host '{host}' is not in the approved GitHub host list.")

    # Reject raw IP addresses even if somehow placed in config
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise SecurityValidationError("IP literal hosts are not allowed.")

    segments = [seg for seg in parsed.path.split("/") if seg]
    if len(segments) < 2:
        raise SecurityValidationError("GitHub URL must follow the format https://github.com/<owner>/<repo>.")

    if any(seg in (".", "..") for seg in segments):
        raise SecurityValidationError("Path traversal segments are not allowed in repository URL.")

    owner = segments[0]
    repo = segments[1].removesuffix(".git")

    # Permit optional /tree/<branch> convenience URLs only
    branch_hint: str | None = None
    if len(segments) > 2:
        if len(segments) >= 4 and segments[2] == "tree":
            branch_hint = validate_branch_name("/".join(segments[3:]))
        else:
            raise SecurityValidationError("URL must point to a repository root or /tree/<branch>.")

    if not _OWNER_RE.match(owner):
        raise SecurityValidationError("Invalid GitHub owner name.")
    if not _REPO_RE.match(repo) or repo in (".", "..") or repo.startswith("."):
        raise SecurityValidationError("Invalid GitHub repository name.")

    canonical = f"https://{host}/{owner}/{repo}"
    return ParsedGitHubRepo(owner=owner, name=repo, canonical_url=canonical, default_branch_hint=branch_hint)


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_outbound_url(url: str, allowed_hosts: set[str], resolve_dns: bool = True) -> None:
    """Validate an outbound download/API URL against host allowlist and SSRF IP rules."""
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError as exc:
        raise SecurityValidationError("Invalid outbound address or port.") from exc
    if parsed.scheme.lower() != "https":
        raise SecurityValidationError("Only HTTPS outbound requests are allowed.")
    if parsed.username or parsed.password:
        raise SecurityValidationError("Outbound URL must not embed credentials.")
    if port not in (None, 443):
        raise SecurityValidationError("Only port 443 is permitted for outbound requests.")

    host = (parsed.hostname or "").lower()
    if host not in allowed_hosts:
        raise SecurityValidationError(f"Outbound host '{host}' is not allowlisted.")

    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        raise SecurityValidationError("IP literal outbound hosts are disallowed.")

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise SecurityValidationError(f"DNS resolution failed for host '{host}': {exc}") from exc
        if not infos:
            raise SecurityValidationError(f"No DNS records found for host '{host}'.")
        for info in infos:
            addr = info[4][0]
            resolved_ip = ipaddress.ip_address(addr)
            if _is_disallowed_ip(resolved_ip):
                raise SecurityValidationError(
                    f"Host '{host}' resolved to disallowed IP address {resolved_ip}."
                )


def safe_resolve_child(base_dir: Path, relative_path: str) -> Path:
    """Safely resolve a relative path strictly inside base_dir (blocks zip-slip/path traversal)."""
    if "\x00" in relative_path:
        raise SecurityValidationError("Path contains null byte.")

    normalized = relative_path.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise SecurityValidationError(f"Absolute path denied: {relative_path!r}")

    base_resolved = base_dir.resolve()
    target = (base_resolved / normalized).resolve()
    try:
        target.relative_to(base_resolved)
    except ValueError as exc:
        raise SecurityValidationError(f"Path traversal denied: {relative_path!r}") from exc
    return target


def mask_secret_value(secret: str) -> str:
    """Mask an extracted secret value so raw credentials are never persisted or exposed."""
    if not secret:
        return "***REDACTED***"
    cleaned = secret.strip()
    if len(cleaned) <= 8:
        return "***REDACTED***"
    return f"{cleaned[:3]}***REDACTED***{cleaned[-2:]}"


def redact_secrets(text: str | None) -> str:
    """Redact known secret/credential patterns from arbitrary text."""
    if not text:
        return ""
    output = text
    for pattern in _SECRET_PATTERNS:
        output = pattern.sub(lambda m: mask_secret_value(m.group(0)), output)
    return output


class SecretRedactingFilter(logging.Filter):
    """Logging filter that strips known credential patterns from all log records."""

    def __init__(self, extra_secrets: Sequence[str] = ()) -> None:
        super().__init__()
        self._extra_secrets = [s for s in extra_secrets if s and len(s) >= 6]

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
            redacted = redact_secrets(msg)
            for secret in self._extra_secrets:
                if secret in redacted:
                    redacted = redacted.replace(secret, "***REDACTED***")
            if redacted != msg:
                record.msg = redacted
                record.args = ()
        except Exception:
            return False  # Drop unformattable log records.
        return True


def scrub_subprocess_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a minimal environment dictionary with application secrets removed."""
    safe_env: dict[str, str] = {}
    for key, value in os.environ.items():
        upper = key.upper()
        if any(marker in upper for marker in _ENV_DENYLIST_SUBSTRINGS):
            continue
        safe_env[key] = value
    safe_env["PYTHONNOUSERSITE"] = "1"
    safe_env["NO_COLOR"] = "1"
    safe_env["TERM"] = "dumb"
    if extra_env:
        safe_env.update(extra_env)
    return safe_env


@dataclass
class SubprocessOutcome:
    """Safe subprocess execution result."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    error: str | None = None


def run_safe_subprocess(
    cmd: Sequence[str],
    cwd: Path | str,
    timeout: int = 120,
    extra_env: dict[str, str] | None = None,
    max_output_bytes: int = 15 * 1024 * 1024,
) -> SubprocessOutcome:
    """Execute a subprocess without shell interpolation, with scrubbed env and strict timeout."""
    if not cmd or not isinstance(cmd, (list, tuple)):
        raise ValueError("Command must be a non-empty list or tuple of arguments.")

    env = scrub_subprocess_env(extra_env)
    popen_kwargs: dict = {
        "args": [str(part) for part in cmd],
        "cwd": str(cwd),
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": env,
        "shell": False,
        "text": False,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["start_new_session"] = True

    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(**popen_kwargs)
        stdout_b, stderr_b = proc.communicate(timeout=timeout)
        stdout = (stdout_b or b"")[:max_output_bytes].decode("utf-8", errors="replace")
        stderr = (stderr_b or b"")[:max_output_bytes].decode("utf-8", errors="replace")
        return SubprocessOutcome(
            returncode=proc.returncode,
            stdout=stdout,
            stderr=redact_secrets(stderr),
            timed_out=False,
        )
    except subprocess.TimeoutExpired:
        if proc is not None:
            _terminate_process_tree(proc)
            try:
                stdout_b, stderr_b = proc.communicate(timeout=5)
                stdout = (stdout_b or b"")[:100_000].decode("utf-8", errors="replace")
                stderr = (stderr_b or b"")[:100_000].decode("utf-8", errors="replace")
            except Exception:
                stdout, stderr = "", ""
        else:
            stdout, stderr = "", ""
        return SubprocessOutcome(
            returncode=-1,
            stdout=stdout,
            stderr=redact_secrets(stderr),
            timed_out=True,
            error=f"Process exceeded timeout of {timeout}s.",
        )
    except FileNotFoundError as exc:
        return SubprocessOutcome(returncode=-1, stdout="", stderr="", error=f"Executable not found: {exc}")
    except Exception as exc:
        return SubprocessOutcome(returncode=-1, stdout="", stderr="", error=redact_secrets(str(exc)))


def _terminate_process_tree(proc: subprocess.Popen[bytes]) -> None:
    """Terminate a timed-out subprocess and its children cleanly."""
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
                shell=False,
            )
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass

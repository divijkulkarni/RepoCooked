"""Security utilities: URL/SSRF validation, path safety, secret redaction, safe subprocesses."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import signal
import socket
import subprocess
import tempfile
import time
from collections.abc import Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from threading import Event, Thread
from urllib.parse import urlparse

from app.core.limits import (
    attach_job,
    last_isolation,
    sandbox_policy,
    scan_workspace,
    scratch_over,
    tool_scope,
    wrap,
)

analyzer_deadline = ContextVar("analyzer_deadline", default=None)
logger = logging.getLogger(__name__)

# Valid GitHub owner and repository segment characters
_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,120}$")

# Secret value patterns for defensive redaction (applied before DB storage, reports, logs, and AI prompts)
_SECRET_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"gsk_[a-zA-Z0-9_-]{16,}"),
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    ),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,255}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bASIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{30,45}\b"),
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9\-_]{20,200}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,100}\b"),
    re.compile(
        r"\bEYJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"
    ),
    re.compile(
        r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"
    ),
    re.compile(
        r"(?i)(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s'\"`]+:[^\s'\"`@]+@[^\s'\"`]+"
    ),
    re.compile(r"(?i)\b(?:https?|git\+https)://[^/\s@]+@[^\s'\"<>]+"),
    re.compile(r"(?i)\b(?:bearer|basic)[ \t]+[A-Za-z0-9_.+/=-]{16,}"),
    re.compile(r"\b(?:npm_|pypi-)[a-zA-Z0-9_-]{24,}"),
    re.compile(r"\bCODEGUARD_SYNTH_SECRET_[A-Za-z0-9_\-]+\b"),
]

_CHILD_KEYS = {
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
}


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


def validate_github_repo_url(
    url: str, allowed_hosts: set[str] | None = None
) -> ParsedGitHubRepo:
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
        raise SecurityValidationError(
            "Only HTTPS GitHub repository URLs are permitted."
        )
    if parsed.username or parsed.password:
        raise SecurityValidationError(
            "Repository URL must not include embedded credentials."
        )
    if parsed.query or parsed.fragment:
        raise SecurityValidationError(
            "Repository URL must not include query strings or fragments."
        )
    if port not in (None, 443):
        raise SecurityValidationError("Only standard HTTPS port 443 is allowed.")

    host = (parsed.hostname or "").lower()
    allowed = allowed_hosts or {"github.com"}
    if host not in allowed:
        raise SecurityValidationError(
            f"Host '{host}' is not in the approved GitHub host list."
        )

    # Reject raw IP addresses even if somehow placed in config
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise SecurityValidationError("IP literal hosts are not allowed.")

    segments = [seg for seg in parsed.path.split("/") if seg]
    if len(segments) < 2:
        raise SecurityValidationError(
            "GitHub URL must follow the format https://github.com/<owner>/<repo>."
        )

    if any(seg in (".", "..") for seg in segments):
        raise SecurityValidationError(
            "Path traversal segments are not allowed in repository URL."
        )

    owner = segments[0]
    repo = segments[1].removesuffix(".git")

    # Permit optional /tree/<branch> convenience URLs only
    branch_hint: str | None = None
    if len(segments) > 2:
        if len(segments) >= 4 and segments[2] == "tree":
            branch_hint = validate_branch_name("/".join(segments[3:]))
        else:
            raise SecurityValidationError(
                "URL must point to a repository root or /tree/<branch>."
            )

    if not _OWNER_RE.match(owner):
        raise SecurityValidationError("Invalid GitHub owner name.")
    if not _REPO_RE.match(repo) or repo in (".", "..") or repo.startswith("."):
        raise SecurityValidationError("Invalid GitHub repository name.")

    canonical = f"https://{host}/{owner}/{repo}"
    return ParsedGitHubRepo(
        owner=owner, name=repo, canonical_url=canonical, default_branch_hint=branch_hint
    )


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_outbound_url(
    url: str, allowed_hosts: set[str], resolve_dns: bool = True
) -> None:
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
        raise SecurityValidationError(
            "Only port 443 is permitted for outbound requests."
        )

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
            raise SecurityValidationError(
                f"DNS resolution failed for host '{host}': {exc}"
            ) from exc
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
        raise SecurityValidationError(
            f"Path traversal denied: {relative_path!r}"
        ) from exc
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
        except (
            TypeError,
            ValueError,
            KeyError,
            IndexError,
            AttributeError,
            RuntimeError,
            OverflowError,
        ):
            return False  # Drop unformattable log records.
        return True


def scrub_subprocess_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a minimal environment dictionary with application secrets removed."""
    safe_env: dict[str, str] = {}
    for key, value in os.environ.items():
        upper = key.upper()
        if upper not in _CHILD_KEYS:
            continue
        safe_env[key] = value
    safe_env["PYTHONSAFEPATH"] = "1"
    safe_env["PYTHONNOUSERSITE"] = "1"
    safe_env["NO_COLOR"] = "1"
    safe_env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    safe_env["SEMGREP_SEND_METRICS"] = "off"
    safe_env["TERM"] = "dumb"
    if os.getenv("RC_ADVISORY_RELAY") == "1":
        safe_env["HTTPS_PROXY"] = "http://egress:3128"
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
    *,
    read_only_dirs: Sequence[Path] = (),
    writable_dirs: Sequence[Path] = (),
    allow_network: bool = False,
) -> SubprocessOutcome:
    """Execute a subprocess without shell interpolation, with scrubbed env and strict timeout."""
    if not cmd or not isinstance(cmd, (list, tuple)):
        raise ValueError("Command must be a non-empty list or tuple of arguments.")

    policy = sandbox_policy.get()
    if policy is not None:
        p_ro, p_rw, p_net = policy
        if not read_only_dirs:
            read_only_dirs = p_ro
        if not writable_dirs:
            writable_dirs = p_rw
        allow_network = allow_network or p_net

    deadline = analyzer_deadline.get()
    if deadline is not None:
        timeout = min(timeout, deadline - time.monotonic())
        if timeout <= 0:
            return SubprocessOutcome(-1, "", "", timed_out=True)
    # Windows Semgrep RPC fails with long TEMP prefixes, independently of source paths.
    # Give each CLI call a fresh short sibling tied to the job lease.
    directory = scan_workspace.get()
    prefix = "tmp"
    if (
        os.name == "nt"
        and directory
        and Path(str(cmd[0])).stem.lower() == "semgrep"
        and re.fullmatch(r"repocooked-job-[a-f0-9]{32}", directory.name)
    ):
        prefix = "sg-" + directory.name[-16:] + "-"
        directory = directory.parent
    with tempfile.TemporaryDirectory(
        dir=directory, prefix=prefix, ignore_cleanup_errors=True
    ) as home:
        env = scrub_subprocess_env(extra_env)
        env.update(
            HOME=home,
            USERPROFILE=home,
            XDG_CONFIG_HOME=home,
            XDG_CACHE_HOME=home,
            TEMP=home,
            TMP=home,
            TMPDIR=home,
            LOCALAPPDATA=home,
            APPDATA=home,
            NPM_CONFIG_CACHE=os.path.join(home, "npm"),
            PIP_CACHE_DIR=os.path.join(home, "pip"),
            OPENBLAS_NUM_THREADS="1",
            OMP_NUM_THREADS="1",
            RAYON_NUM_THREADS="2",
            NPM_CONFIG_USERCONFIG=os.path.join(home, ".npmrc"),
        )
        return _run(
            cmd,
            cwd,
            timeout,
            env,
            max_output_bytes,
            read_only_dirs=read_only_dirs,
            writable_dirs=writable_dirs,
            allow_network=allow_network,
        )


def _run(
    cmd,
    cwd,
    timeout,
    env,
    max_output_bytes,
    *,
    read_only_dirs=(),
    writable_dirs=(),
    allow_network=False,
):

    scope = tool_scope.get()
    job = None
    if scope:
        cfg, stop = scope
        if stop.is_set():
            return SubprocessOutcome(-1, "", "", error="Scan cancelled.")
        mode = getattr(cfg, "sandbox_mode", "auto")
        if os.name == "nt" and mode in {"auto", "appcontainer"}:
            from app.core.win_sandbox import (
                SandboxUnavailableError,
                can_sandbox_executable,
                prepare_npm_appcontainer_cmd,
                run_in_appcontainer,
            )

            cmd_list = [str(part) for part in cmd]
            npm_rewrite = prepare_npm_appcontainer_cmd(cmd_list)
            extra_rx: list[Path] = []
            eligible = False
            if npm_rewrite is not None:
                cmd_list, extra_rx = npm_rewrite
                eligible = True
            else:
                eligible, extra_rx = can_sandbox_executable(cmd_list[0])
            if eligible:
                ro = [*read_only_dirs, *extra_rx]
                try:
                    last_isolation.set(
                        "appcontainer-net" if allow_network else "appcontainer-offline"
                    )
                    return run_in_appcontainer(
                        cmd_list,
                        cwd,
                        env["HOME"],
                        timeout,
                        env,
                        cfg,
                        stop,
                        read_only_dirs=ro,
                        writable_dirs=writable_dirs,
                        allow_network=allow_network,
                        max_output_bytes=max_output_bytes,
                    )
                except (
                    SandboxUnavailableError,
                    OSError,
                    subprocess.SubprocessError,
                ) as exc:
                    # A supported tool must not silently retry outside its sandbox.
                    last_isolation.set("failed-closed")
                    logger.warning("AppContainer setup failed (%s)", type(exc).__name__)
                    return SubprocessOutcome(
                        -1, "", "", error="Windows AppContainer setup failed."
                    )
            elif mode == "appcontainer":
                last_isolation.set("failed-closed")
                return SubprocessOutcome(
                    -1,
                    "",
                    "",
                    error=(
                        "Windows AppContainer required but this analyzer runtime is not "
                        "accessible inside an AppContainer without altering system Python ACLs."
                    ),
                )
        if os.name == "nt":
            last_isolation.set("unsandboxed-job")
        elif os.getenv("RC_RUNNER_MODE") == "offline":
            last_isolation.set("linux-runner-offline")
        elif os.getenv("RC_RUNNER_MODE") == "advisory":
            last_isolation.set("linux-runner-advisory")
        else:
            last_isolation.set("linux-rlimit")
        cmd = wrap(cmd, cfg)
    popen_kwargs: dict = {
        "args": [str(part) for part in cmd],
        "cwd": str(cwd),
        "stdin": subprocess.PIPE if scope and os.name == "nt" else subprocess.DEVNULL,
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
        if scope and os.name == "nt":
            job = attach_job(proc, cfg)
        # Drain both pipes concurrently and enforce limits before buffering all output.
        exceeded = Event()
        streams = [bytearray(), bytearray()]

        def drain(pipe, buf):
            with pipe:
                while chunk := pipe.read1(65536):
                    if len(buf) + len(chunk) > max_output_bytes:
                        exceeded.set()
                        _terminate_process_tree(proc)
                        return
                    buf.extend(chunk)

        readers = [
            Thread(target=drain, args=(pipe, buf), daemon=True)
            for pipe, buf in zip((proc.stdout, proc.stderr), streams, strict=True)
        ]
        for thread in readers:
            thread.start()
        try:
            if scope:
                expires = time.monotonic() + timeout
                while proc.poll() is None:
                    if stop.is_set() or scratch_over(
                        env["HOME"], cfg.tool_scratch_mb << 20
                    ):
                        _terminate_process_tree(proc)
                        return SubprocessOutcome(
                            -1,
                            "",
                            "",
                            error="Scan cancelled or scratch budget exceeded.",
                        )
                    if time.monotonic() >= expires:
                        raise subprocess.TimeoutExpired(cmd, timeout)
                    try:
                        proc.wait(
                            timeout=min(0.2, max(0.001, expires - time.monotonic()))
                        )
                    except subprocess.TimeoutExpired:
                        continue
                if scratch_over(env["HOME"], cfg.tool_scratch_mb << 20):
                    return SubprocessOutcome(
                        -1, "", "", error="Scratch budget exceeded."
                    )
            else:
                proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _terminate_process_tree(proc)
            proc.wait(timeout=5)
            return SubprocessOutcome(
                -1, "", "", timed_out=True, error="Process deadline reached."
            )
        finally:
            for thread in readers:
                thread.join(timeout=2)
        if exceeded.is_set() or any(thread.is_alive() for thread in readers):
            return SubprocessOutcome(
                -1, "", "", error="Analyzer output exceeded capture limits."
            )
        return SubprocessOutcome(
            proc.returncode,
            streams[0].decode("utf8", "replace"),
            redact_secrets(streams[1].decode("utf8", "replace")),
        )
    except FileNotFoundError as exc:
        return SubprocessOutcome(
            returncode=-1, stdout="", stderr="", error=f"Executable not found: {exc}"
        )
    except (
        OSError,
        subprocess.SubprocessError,
        RuntimeError,
        ValueError,
        TypeError,
        ImportError,
    ) as exc:
        return SubprocessOutcome(
            returncode=-1, stdout="", stderr="", error=redact_secrets(str(exc))
        )
    finally:
        if job is not None:
            job.Close()
        if proc is not None and proc.poll() is None:
            _terminate_process_tree(proc)
            proc.wait(timeout=5)


def _taskkill_path():
    """Use the Windows system directory, independent of cwd and PATH."""
    import ctypes

    buf = ctypes.create_unicode_buffer(32768)
    length = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
    if not 0 < length < len(buf):
        raise OSError("Windows system directory unavailable")
    return str(Path(buf.value) / "taskkill.exe")


def _terminate_process_tree(proc: subprocess.Popen[bytes]) -> None:
    """Terminate a timed-out subprocess and its children cleanly."""
    try:
        if os.name == "nt":
            subprocess.run(
                [_taskkill_path(), "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=True,
                shell=False,
            )
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        try:
            proc.kill()
        except ProcessLookupError:
            return

"""Windows-native AppContainer + Job Object sandbox for analyzer subprocesses.

Provides kernel-enforced filesystem, network, and UI isolation without requiring
administrator privileges or Docker:
- Unique per-invocation AppContainer profile & SID so concurrent scans cannot
  access each other's snapshots or scratch directories.
- Zero capabilities for offline analyzers (blocks outbound network access).
- ``internetClient`` capability (S-1-15-3-1) only when explicitly requested
  for dependency advisory lookups (npm-audit / pip-audit), while still blocking
  all unrelated user files, SSH keys, browser profiles, credentials, and DBs.
- Explicit read-only (RX) ACL grants only on the target snapshot and required
  tool directory; explicit modify (M) grant only on the disposable scratch dir.
- Job Object limits (CPU user time, job memory, active processes, kill-on-close,
  and UI restrictions) attached while the child is suspended before resuming.
- Fails closed whenever isolation cannot be established.
"""

from __future__ import annotations

import ctypes
import logging
import os
import subprocess
import time
import uuid
from ctypes import wintypes
from pathlib import Path
from threading import Event, Thread

logger = logging.getLogger(__name__)

# Well-known capability SID for outbound internet client only (no private network / loopback).
CAP_INTERNET_CLIENT = "S-1-15-3-1"

_PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
_PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
_EXTENDED_STARTUPINFO_PRESENT = 0x00080000
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_CREATE_SUSPENDED = 0x00000004
_CREATE_NO_WINDOW = 0x08000000
_STARTF_USESTDHANDLES = 0x00000100
_SE_GROUP_ENABLED = 0x00000004
_HANDLE_FLAG_INHERIT = 0x00000001
_JOB_OBJECT_BASIC_UI_RESTRICTIONS = 4
_JOB_OBJECT_UILIMIT_ALL = 0x000000FF


class SandboxUnavailableError(RuntimeError):
    """Raised when required Windows AppContainer isolation cannot be established."""


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class _SECURITY_CAPABILITIES(ctypes.Structure):
    _fields_ = [
        ("AppContainerSid", ctypes.c_void_p),
        ("Capabilities", ctypes.POINTER(_SID_AND_ATTRIBUTES)),
        ("CapabilityCount", wintypes.DWORD),
        ("Reserved", wintypes.DWORD),
    ]


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class _STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [("StartupInfo", _STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


class _BASIC_UI_RESTRICTIONS(ctypes.Structure):
    _fields_ = [("UIRestrictionsClass", wintypes.DWORD)]


def _system_tool(name: str) -> str:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    buf = ctypes.create_unicode_buffer(32768)
    length = kernel32.GetSystemDirectoryW(buf, len(buf))
    if not 0 < length < len(buf):
        raise SandboxUnavailableError("Windows system directory unavailable.")
    return str(Path(buf.value) / name)


def _grant_sid(path: Path, sid_str: str, rights: str) -> None:
    if rights not in {"RX", "M"}:
        raise ValueError("Unsupported ACL right")
    resolved = path.resolve(strict=True)
    res = subprocess.run(
        [
            _system_tool("icacls.exe"),
            str(resolved),
            "/grant",
            f"*{sid_str}:(OI)(CI){rights}",
            "/Q",
        ],
        capture_output=True,
        timeout=15,
        check=False,
        shell=False,
    )
    if res.returncode != 0:
        raise SandboxUnavailableError(
            f"Could not apply {rights} ACL for sandbox SID on {resolved.name}."
        )


def _revoke_sid(path: Path, sid_str: str) -> None:
    try:
        subprocess.run(
            [
                _system_tool("icacls.exe"),
                str(path),
                "/remove",
                f"*{sid_str}",
                "/Q",
            ],
            capture_output=True,
            timeout=15,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _create_appcontainer() -> tuple[str, ctypes.c_void_p, str]:
    userenv = ctypes.WinDLL("userenv", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    name = "RepoCooked.Scan." + uuid.uuid4().hex[:16]
    sid_ptr = ctypes.c_void_p()
    hr = userenv.CreateAppContainerProfile(
        name,
        name,
        "RepoCooked ephemeral analyzer sandbox",
        None,
        0,
        ctypes.byref(sid_ptr),
    )
    if hr != 0 or not sid_ptr.value:
        raise SandboxUnavailableError(
            f"CreateAppContainerProfile failed (hr={hr & 0xFFFFFFFF:#x})."
        )
    str_ptr = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)):
        userenv.DeleteAppContainerProfile(name)
        raise SandboxUnavailableError("ConvertSidToStringSidW failed.")
    sid_str = str_ptr.value
    kernel32.LocalFree(str_ptr)
    return name, sid_ptr, sid_str


def _delete_appcontainer(name: str, sid_ptr: ctypes.c_void_p) -> None:
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    userenv = ctypes.WinDLL("userenv", use_last_error=True)
    try:
        if sid_ptr and sid_ptr.value:
            advapi32.FreeSid(sid_ptr)
    except (OSError, ValueError):
        pass
    try:
        userenv.DeleteAppContainerProfile(name)
    except (OSError, ValueError):
        pass


def _apply_ui_restrictions(job_handle) -> None:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ui = _BASIC_UI_RESTRICTIONS(UIRestrictionsClass=_JOB_OBJECT_UILIMIT_ALL)
    ok = kernel32.SetInformationJobObject(
        int(job_handle),
        _JOB_OBJECT_BASIC_UI_RESTRICTIONS,
        ctypes.byref(ui),
        ctypes.sizeof(ui),
    )
    if not ok:
        raise SandboxUnavailableError("Could not apply Job Object UI restrictions.")


def _create_job(cfg):
    import win32job as job

    handle = job.CreateJobObject(None, "RepoCooked-AC-" + uuid.uuid4().hex)
    limits = job.QueryInformationJobObject(
        handle, job.JobObjectExtendedLimitInformation
    )
    basic = limits["BasicLimitInformation"]
    basic["LimitFlags"] = (
        job.JOB_OBJECT_LIMIT_JOB_TIME
        | job.JOB_OBJECT_LIMIT_JOB_MEMORY
        | job.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    )
    basic["ActiveProcessLimit"] = 24
    basic["PerJobUserTimeLimit"] = cfg.tool_cpu_seconds * 10_000_000
    limits["JobMemoryLimit"] = cfg.tool_memory_mb << 20
    job.SetInformationJobObject(handle, job.JobObjectExtendedLimitInformation, limits)
    _apply_ui_restrictions(handle)
    return handle


def _is_writable_by_appcontainer_target(path: Path) -> bool:
    """Return True if path is safe for a per-invocation RX ACL grant (user-owned dir, not Program Files/Windows)."""
    try:
        resolved = path.resolve(strict=True)
        if resolved == Path(resolved.anchor) or resolved == Path.home():
            return False
        low = str(resolved).lower()
        for protected in (
            os.environ.get("WINDIR", r"C:\Windows").lower(),
            os.environ.get("PROGRAMFILES", r"C:\Program Files").lower(),
            os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)").lower(),
        ):
            if protected and (low == protected or low.startswith(protected + "\\")):
                return False
        # Do not touch system-wide Python install directories under AppData\Local\Programs
        return "\\appdata\\local\\programs\\" not in low
    except OSError:
        return False


def can_sandbox_executable(exe: str) -> tuple[bool, list[Path]]:
    """Determine if an analyzer executable can run inside a Windows AppContainer
    without modifying system-wide or user Python installation ACLs.

    Returns (eligible, extra_rx_dirs_to_grant).
    """
    if os.name != "nt" or not exe:
        return False, []
    try:
        resolved = Path(exe).resolve(strict=True)
    except OSError:
        return False, []

    name = resolved.name.lower()
    # Native standalone binaries (ruff, gitleaks) and Node-launched npm CLI run cleanly
    # in AppContainer with RX on their own directory only.
    if name in {"ruff.exe", "gitleaks.exe"}:
        parent = resolved.parent
        # For venv\Scripts\ruff.exe grant only Scripts (or the tool folder for gitleaks)
        if _is_writable_by_appcontainer_target(parent):
            return True, [parent]
        # System-installed under Program Files already grants RX to AppContainer
        return True, []

    if name in {"node.exe", "npm.cmd"}:
        return False, []

    # Check if executable is a Python script shim inside a venv whose base_prefix
    # already sits outside AppData\Local\Programs (e.g. Program Files).
    low_base = str(Path(os.sys.base_prefix).resolve()).lower()
    if "\\appdata\\local\\programs\\" not in low_base and name in {
        "bandit.exe",
        "pip-audit.exe",
        "semgrep.exe",
    }:
        venv_root = Path(os.sys.prefix).resolve()
        if (
            venv_root != Path(os.sys.base_prefix).resolve()
            and resolved.is_relative_to(venv_root)
            and _is_writable_by_appcontainer_target(venv_root)
        ):
            return True, [venv_root]
    return False, []


def prepare_npm_appcontainer_cmd(cmd: list[str]) -> tuple[list[str], list[Path]] | None:
    """Convert `[npm.cmd, ...]` to `[node.exe, --preserve-symlinks, --preserve-symlinks-main, npm-cli.js, ...]`.

    Avoids cmd.exe entirely and prevents Node's realpathSync from failing with EPERM on drive roots
    inside an AppContainer.
    """
    import shutil

    if not cmd or os.name != "nt":
        return None
    exe = Path(str(cmd[0]))
    if exe.name.lower() not in {"npm.cmd", "npm"}:
        return None
    node = shutil.which("node.exe")
    if not node:
        return None
    shim_dir = exe.resolve().parent
    candidates = [
        shim_dir / "node_modules" / "npm" / "bin" / "npm-cli.js",
        shim_dir.parent / "npm" / "bin" / "npm-cli.js",
    ]
    cli = next((c for c in candidates if c.is_file()), None)
    if cli is None:
        return None
    grant_dir = cli.parents[1]
    extra_dirs = [grant_dir] if _is_writable_by_appcontainer_target(grant_dir) else []
    rewritten = [
        node,
        "--preserve-symlinks",
        "--preserve-symlinks-main",
        str(cli),
        *[str(a) for a in cmd[1:]],
    ]
    return rewritten, extra_dirs


def run_in_appcontainer(
    cmd: list[str],
    cwd: Path | str,
    home: str,
    timeout: float,
    env: dict[str, str],
    cfg,
    stop: Event,
    *,
    read_only_dirs: list[Path] = (),
    writable_dirs: list[Path] = (),
    allow_network: bool = False,
    max_output_bytes: int = 15 * 1024 * 1024,
):
    """Execute `cmd` inside an ephemeral Windows AppContainer + Job Object.

    Raises SandboxUnavailableError if isolation cannot be established.
    """
    import pywintypes
    import win32file
    import win32pipe
    import win32security

    from app.core.limits import scratch_over
    from app.core.security import SubprocessOutcome, redact_secrets

    if os.name != "nt":
        raise SandboxUnavailableError("AppContainer is Windows-only.")

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    # Deduplicate read-only directories and ensure they exist
    ro_dirs: list[Path] = []
    seen: set[str] = set()
    for d in read_only_dirs:
        p = Path(d).resolve(strict=True)
        key = str(p).lower()
        if key not in seen:
            seen.add(key)
            ro_dirs.append(p)

    home_path = Path(home).resolve(strict=True)
    profile_name, sid_ptr, sid_str = _create_appcontainer()
    granted: list[Path] = []
    job_handle = None
    pi = _PROCESS_INFORMATION()
    attr_buf = None
    initialized = resumed = False
    h_out_r = h_out_w = h_err_r = h_err_w = h_nul = None
    cap_ptr = ctypes.c_void_p()

    try:
        for ro in ro_dirs:
            if _is_writable_by_appcontainer_target(ro):
                _grant_sid(ro, sid_str, "RX")
                granted.append(ro)
        _grant_sid(home_path, sid_str, "M")
        granted.append(home_path)
        for wd in writable_dirs:
            w_path = Path(wd).resolve(strict=True)
            if str(w_path).lower() != str(
                home_path
            ).lower() and _is_writable_by_appcontainer_target(w_path):
                _grant_sid(w_path, sid_str, "M")
                granted.append(w_path)

        # Create anonymous pipes for stdout/stderr (only write ends are inheritable)
        sa = win32security.SECURITY_ATTRIBUTES()
        sa.bInheritHandle = False
        h_out_r, h_out_w = win32pipe.CreatePipe(sa, 0)
        h_err_r, h_err_w = win32pipe.CreatePipe(sa, 0)
        kernel32.SetHandleInformation(
            int(h_out_w), _HANDLE_FLAG_INHERIT, _HANDLE_FLAG_INHERIT
        )
        kernel32.SetHandleInformation(
            int(h_err_w), _HANDLE_FLAG_INHERIT, _HANDLE_FLAG_INHERIT
        )

        # Inheritable NUL stdin
        sa_in = win32security.SECURITY_ATTRIBUTES()
        sa_in.bInheritHandle = True
        h_nul = win32file.CreateFile(
            "NUL",
            win32file.GENERIC_READ,
            win32file.FILE_SHARE_READ | win32file.FILE_SHARE_WRITE,
            sa_in,
            win32file.OPEN_EXISTING,
            0,
            None,
        )

        caps_arr = None
        cap_count = 0
        if allow_network:
            if not advapi32.ConvertStringSidToSidW(
                CAP_INTERNET_CLIENT, ctypes.byref(cap_ptr)
            ):
                raise SandboxUnavailableError("Failed to create internetClient SID.")
            caps_arr = (_SID_AND_ATTRIBUTES * 1)(
                _SID_AND_ATTRIBUTES(cap_ptr, _SE_GROUP_ENABLED)
            )
            cap_count = 1

        sc = _SECURITY_CAPABILITIES(
            AppContainerSid=sid_ptr,
            Capabilities=caps_arr,
            CapabilityCount=cap_count,
            Reserved=0,
        )

        size = ctypes.c_size_t(0)
        kernel32.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(size))
        attr_buf = ctypes.create_string_buffer(size.value)
        if not kernel32.InitializeProcThreadAttributeList(
            attr_buf, 2, 0, ctypes.byref(size)
        ):
            raise SandboxUnavailableError("InitializeProcThreadAttributeList failed.")
        initialized = True
        # Never inherit unrelated handles, including concurrent scans' pipes.
        handles = (wintypes.HANDLE * 3)(int(h_nul), int(h_out_w), int(h_err_w))
        if not kernel32.UpdateProcThreadAttribute(
            attr_buf,
            0,
            _PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            ctypes.byref(handles),
            ctypes.sizeof(handles),
            None,
            None,
        ):
            raise SandboxUnavailableError("Cannot restrict inherited handles.")
        if not kernel32.UpdateProcThreadAttribute(
            attr_buf,
            0,
            _PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            ctypes.byref(sc),
            ctypes.sizeof(sc),
            None,
            None,
        ):
            raise SandboxUnavailableError("UpdateProcThreadAttribute failed.")

        si = _STARTUPINFOEXW()
        si.StartupInfo.cb = ctypes.sizeof(si)
        si.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
        si.StartupInfo.hStdInput = int(h_nul)
        si.StartupInfo.hStdOutput = int(h_out_w)
        si.StartupInfo.hStdError = int(h_err_w)
        si.lpAttributeList = ctypes.cast(attr_buf, ctypes.c_void_p)

        env_items = [
            f"{k}={v}" for k, v in env.items() if "\x00" not in k and "\x00" not in v
        ]
        env_buf = ctypes.create_unicode_buffer("\x00".join(env_items) + "\x00\x00")
        cmdline = subprocess.list2cmdline([str(c) for c in cmd])

        ok = kernel32.CreateProcessW(
            str(Path(cmd[0]).resolve(strict=True)),
            ctypes.create_unicode_buffer(cmdline),
            None,
            None,
            True,
            _EXTENDED_STARTUPINFO_PRESENT
            | _CREATE_UNICODE_ENVIRONMENT
            | _CREATE_SUSPENDED
            | _CREATE_NO_WINDOW,
            env_buf,
            str(cwd),
            ctypes.byref(si),
            ctypes.byref(pi),
        )
        if not ok:
            err = ctypes.get_last_error()
            raise SandboxUnavailableError(
                f"CreateProcessW in AppContainer failed (WinError {err})."
            )

        # Attach Job Object BEFORE resuming the first thread
        job_handle = _create_job(cfg)
        import win32job as job

        job.AssignProcessToJobObject(job_handle, int(pi.hProcess))

        # Close parent copies of write ends so readers receive EOF when child exits
        h_out_w.Close()
        h_out_w = None
        h_err_w.Close()
        h_err_w = None
        h_nul.Close()
        h_nul = None

        if stop.is_set():
            return SubprocessOutcome(-1, "", "", error="Scan cancelled.")
        if kernel32.ResumeThread(pi.hThread) == -1:
            raise SandboxUnavailableError("Could not resume sandbox process.")
        resumed = True

        exceeded = Event()
        streams = [bytearray(), bytearray()]

        def drain(handle, buf):
            try:
                while True:
                    _hr, chunk = win32file.ReadFile(handle, 65536)
                    if not chunk:
                        break
                    if len(buf) + len(chunk) > max_output_bytes:
                        exceeded.set()
                        kernel32.TerminateJobObject(int(job_handle), 125)
                        return
                    buf.extend(chunk)
            except (OSError, pywintypes.error):
                # Broken pipe (ERROR_BROKEN_PIPE=109) signals EOF cleanly
                return
            finally:
                try:
                    handle.Close()
                except (OSError, pywintypes.error):
                    logger.debug("Pipe handle already closed")

        readers = [
            Thread(target=drain, args=(h, buf), daemon=True)
            for h, buf in zip((h_out_r, h_err_r), streams, strict=True)
        ]
        h_out_r = h_err_r = None
        for t in readers:
            t.start()

        expires = time.monotonic() + timeout
        timed_out = False
        cancelled = False
        while True:
            rc = kernel32.WaitForSingleObject(pi.hProcess, 150)
            if rc == 0:  # WAIT_OBJECT_0
                break
            if stop.is_set() or scratch_over(str(home_path), cfg.tool_scratch_mb << 20):
                cancelled = True
                kernel32.TerminateJobObject(int(job_handle), 125)
                kernel32.WaitForSingleObject(pi.hProcess, 5000)
                break
            if time.monotonic() >= expires:
                timed_out = True
                kernel32.TerminateJobObject(int(job_handle), 124)
                kernel32.WaitForSingleObject(pi.hProcess, 5000)
                break

        for t in readers:
            t.join(timeout=2)

        if timed_out:
            return SubprocessOutcome(
                -1, "", "", timed_out=True, error="Process deadline reached."
            )
        if cancelled:
            return SubprocessOutcome(
                -1, "", "", error="Scan cancelled or scratch budget exceeded."
            )
        if exceeded.is_set() or any(t.is_alive() for t in readers):
            return SubprocessOutcome(
                -1, "", "", error="Analyzer output exceeded capture limits."
            )
        if scratch_over(str(home_path), cfg.tool_scratch_mb << 20):
            return SubprocessOutcome(-1, "", "", error="Scratch budget exceeded.")

        exit_code = wintypes.DWORD(1)
        kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(exit_code))
        return SubprocessOutcome(
            int(exit_code.value),
            streams[0].decode("utf8", "replace"),
            redact_secrets(streams[1].decode("utf8", "replace")),
        )
    finally:
        # Assignment or job creation may have failed with a suspended child.
        if pi.hProcess and not resumed:
            kernel32.TerminateProcess(pi.hProcess, 125)
            kernel32.WaitForSingleObject(pi.hProcess, 5000)
        if initialized:
            kernel32.DeleteProcThreadAttributeList(attr_buf)
        if cap_ptr and cap_ptr.value:
            kernel32.LocalFree(cap_ptr)
        for h in (h_out_r, h_out_w, h_err_r, h_err_w, h_nul):
            if h is not None:
                try:
                    h.Close()
                except (OSError, pywintypes.error):
                    logger.debug("Handle already closed")
        if pi.hThread:
            kernel32.CloseHandle(pi.hThread)
        if pi.hProcess:
            kernel32.CloseHandle(pi.hProcess)
        if job_handle is not None:
            try:
                job_handle.Close()
            except (OSError, pywintypes.error):
                logger.debug("Job handle already closed")
        for path in granted:
            _revoke_sid(path, sid_str)
        _delete_appcontainer(profile_name, sid_ptr)

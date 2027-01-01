"""Per-tool resource policy for the local runner."""

import os
import sys
import uuid
from contextvars import ContextVar
from pathlib import Path

scan_workspace = ContextVar("scan_workspace", default=None)
tool_scope = ContextVar("tool_scope", default=None)
last_isolation = ContextVar("last_isolation", default="")
sandbox_policy = ContextVar("sandbox_policy", default=None)


def wrap(cmd, cfg):
    return [
        sys.executable,
        "-I",
        "-S",
        str(Path(__file__).with_name("tool_gate.py")),
        str(cfg.tool_cpu_seconds),
        str(cfg.tool_memory_mb << 20),
        str(cfg.tool_scratch_mb << 20),
        *cmd,
    ]


def attach_job(proc, cfg):
    import win32api
    import win32job as job

    handle = job.CreateJobObject(None, "RepoCooked-" + uuid.uuid4().hex)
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
    # Restrict clipboard, desktop, handle, and window access for child processes.
    import ctypes
    from ctypes import wintypes

    class _BasicUIRestrictions(ctypes.Structure):
        _fields_ = [("UIRestrictionsClass", wintypes.DWORD)]

    ui = _BasicUIRestrictions(UIRestrictionsClass=0x000000FF)
    ctypes.WinDLL("kernel32", use_last_error=True).SetInformationJobObject(
        int(handle), 4, ctypes.byref(ui), ctypes.sizeof(ui)
    )
    process = win32api.OpenProcess(0x0101, False, proc.pid)
    try:
        job.AssignProcessToJobObject(handle, process)
    finally:
        process.Close()
    proc.stdin.write(b"1")
    proc.stdin.close()
    return handle


def scratch_over(home, limit):
    total = 0
    for root, dirs, names in os.walk(home, followlinks=False):
        if os.name == "nt":
            kept = []
            for d in dirs:
                try:
                    if os.lstat(os.path.join(root, d)).st_file_attributes & 0x400:
                        continue
                except OSError:
                    continue
                kept.append(d)
            dirs[:] = kept
        for name in names:
            try:
                st = os.lstat(os.path.join(root, name))
                if os.name == "nt" and st.st_file_attributes & 0x400:
                    continue
                total += st.st_size
            except OSError:
                continue
            # Linux RLIMIT_FSIZE can stop a write at exactly the budget.
            # A full workspace has no headroom for additional analyzer output.
            if total >= limit:
                return True
    return False

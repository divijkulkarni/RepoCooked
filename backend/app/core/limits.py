"""Per-tool resource policy for the local runner."""

import os
import sys
import uuid
from contextvars import ContextVar
from pathlib import Path

scan_workspace = ContextVar("scan_workspace", default=None)
tool_scope = ContextVar("tool_scope", default=None)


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
    for root, _, names in os.walk(home, followlinks=False):
        for name in names:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except FileNotFoundError:
                continue
            # Linux RLIMIT_FSIZE can stop a write at exactly the budget.
            # A full workspace has no headroom for additional analyzer output.
            if total >= limit:
                return True
    return False

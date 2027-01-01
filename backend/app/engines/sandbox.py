"""A host-side, fail-closed runner for a trusted local Linux image."""

import json
import shutil
import subprocess
import uuid

from app.core.security import run_safe_subprocess, scrub_subprocess_env
from app.engines.analyzers.base import AnalyzerResult
from app.engines.normalizer import NormalizedFinding


def command(cli, name, root, adapter, cfg, timeout):
    path = str(root.resolve(strict=True))
    if "," in path or '"' in path:
        raise ValueError("Unsupported bind mount path")
    return [
        cli,
        "run",
        "--pull=never",
        "--rm",
        "--name",
        name,
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=65534:65534",
        "--pids-limit=64",
        "--cpus=1",
        f"--memory={cfg.tool_memory_mb}m",
        f"--memory-swap={cfg.tool_memory_mb}m",
        f"--ulimit=cpu={cfg.tool_cpu_seconds}:{cfg.tool_cpu_seconds}",
        "--tmpfs",
        f"/tmp:rw,nosuid,nodev,noexec,size={cfg.tool_scratch_mb}m",
        "--mount",
        f"type=bind,source={path},target=/snapshot,readonly",
        "--env",
        "HOME=/tmp",
        "--env",
        "PYTHONDONTWRITEBYTECODE=1",
        "--entrypoint",
        "python",
        cfg.sandbox_image,
        "-I",
        "-B",
        "/app/sandbox_entry.py",
        adapter.name,
        str(timeout),
    ]


def isolated(adapter, root, cfg, timeout):
    def status(state, msg):
        return AnalyzerResult(
            adapter.name,
            adapter.display_name,
            adapter.target_languages,
            state,
            message=msg,
        )

    if adapter.name in {"pip-audit", "npm-audit"}:
        return status("unavailable", "Offline sandbox blocks network advisory lookups.")
    cli = shutil.which("docker")
    if not cli:
        return status("unavailable", "Offline sandbox requires the local Docker CLI.")
    name = "rc-tool-" + uuid.uuid4().hex
    result = run_safe_subprocess(
        command(cli, name, root, adapter, cfg, timeout), root.parent, timeout=timeout
    )
    if result.error or result.timed_out or result.returncode:
        # A killed CLI may leave the process in the daemon. Only address our random name.
        try:
            subprocess.run(
                [cli, "rm", "-f", name],
                check=False,
                timeout=8,
                capture_output=True,
                cwd=root.parent,
                env=scrub_subprocess_env(),
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
        return status(
            "timeout" if result.timed_out else "failed",
            "Offline sandbox did not finish. No host fallback.",
        )
    data = json.loads(result.stdout)
    if data["name"] != adapter.name:
        raise ValueError("Wrong tool response")
    data["findings"] = [NormalizedFinding(**f) for f in data["findings"]]
    return AnalyzerResult(**data)

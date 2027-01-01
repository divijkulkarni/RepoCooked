"""Isolated analyzer RPC server & client.

Only adapter identifiers and validated read-only snapshot paths cross IPC.
Supports separate offline (no network) and advisory (egress-allowlisted) modes
so offline analyzers never share a network namespace with outbound lookups.
"""

from __future__ import annotations

import argparse
import os
import re
import signal
import socket
import socketserver
import time
from dataclasses import asdict
from pathlib import Path
from threading import Event

from app.core.config import get_settings
from app.core.limits import last_isolation, tool_scope
from app.engines.analyzers import get_all_adapters
from app.engines.analyzers.base import AnalyzerResult
from app.engines.normalizer import NormalizedFinding
from app.intelligence.language_detector import detect_languages
from app.sandbox import MAX_RESULT, receive, send

SOCKET = "/ipc/analyze.sock"
ADVISORY_TOOLS = frozenset({"pip-audit", "npm-audit"})
_RUNNER_MODE = "all"
_RUNNER_SOCKET = SOCKET


def _socket_for(adapter_name: str) -> str:
    if adapter_name in ADVISORY_TOOLS:
        return (
            os.getenv("RC_ADVISORY_SOCKET") or os.getenv("RC_OFFLINE_SOCKET") or SOCKET
        )
    return os.getenv("RC_OFFLINE_SOCKET") or SOCKET


def analyze(adapter, root, timeout):
    deadline = time.monotonic() + timeout
    sock_path = _socket_for(adapter.name)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(timeout)
        sock.connect(sock_path)
        send(sock, [adapter.name, str(root), int(max(1, timeout))], 4096)
        data = receive(sock, MAX_RESULT, deadline)
    if data["name"] != adapter.name or len(data["findings"]) > 10000:
        raise ValueError("Invalid analyzer reply")
    data["findings"] = [NormalizedFinding(**item) for item in data["findings"]]
    return AnalyzerResult(**data)


def snapshot(path):
    # Resolve first, so a link cannot substitute a path outside the snapshot.
    root = Path(path).resolve(strict=True)
    if (
        not re.fullmatch(
            r"/snapshots/(repocooked-job-[a-f0-9]{32}/)?(codeguard_(repo|sample)_[a-z0-9_]+/src(/[^/]+)?|rc_delta_[a-z0-9_]+)",
            str(root),
        )
        or not root.is_dir()
    ):
        raise ValueError("Invalid snapshot")
    return root


def _deadline(signum, frame):
    # Unwind the command wrapper so its finally block reaps the tool process group.
    raise TimeoutError("Analyzer RPC deadline reached")


def _tool_allowed(name: str, mode: str) -> bool:
    if mode == "offline":
        return name not in ADVISORY_TOOLS
    if mode == "advisory":
        return name in ADVISORY_TOOLS
    return True


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        scope_token = None
        iso_token = None
        try:
            name, path, seconds = receive(self.request, 4096, time.monotonic() + 4)
            if type(seconds) is not int or not 1 <= seconds <= 3600:
                raise ValueError("Invalid timeout")
            if not _tool_allowed(name, _RUNNER_MODE):
                raise ValueError("Tool not allowed in this runner mode")
            signal.signal(signal.SIGALRM, _deadline)
            signal.alarm(seconds + 2)
            adapter = next(a for a in get_all_adapters() if a.name == name)
            root = snapshot(path)
            files = [
                p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()
            ]
            # Enforce per-tool RLIMIT_CPU, RLIMIT_AS, RLIMIT_FSIZE, MALLOC_ARENA_MAX,
            # NODE_OPTIONS=--jitless, and RLIMIT_STACK inside the isolated runner too.
            scope_token = tool_scope.set((get_settings(), Event()))
            iso_label = (
                "linux-runner-offline"
                if _RUNNER_MODE == "offline"
                else "linux-runner-advisory"
                if _RUNNER_MODE == "advisory"
                else "linux-runner-isolated"
            )
            iso_token = last_isolation.set(iso_label)
            result = adapter.run(root, detect_languages(root, files), timeout=seconds)
            result.diagnostics = {**result.diagnostics, "isolation": iso_label}
            self.request.settimeout(5)
            send(self.request, asdict(result))
        except (
            OSError,
            EOFError,
            ValueError,
            TypeError,
            StopIteration,
            RuntimeError,
        ) as exc:
            print("Analyzer request failed", type(exc).__name__, flush=True)
        finally:
            signal.alarm(0)
            if iso_token is not None:
                last_isolation.reset(iso_token)
            if scope_token is not None:
                tool_scope.reset(scope_token)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="RepoCooked isolated analyzer runner")
    parser.add_argument(
        "--mode",
        choices=("all", "offline", "advisory"),
        default=os.getenv("RC_RUNNER_MODE", "all"),
    )
    parser.add_argument("--socket", default=os.getenv("RC_RUNNER_SOCKET", SOCKET))
    args = parser.parse_args()
    _RUNNER_MODE = args.mode
    _RUNNER_SOCKET = args.socket
    os.environ["RC_RUNNER_MODE"] = args.mode

    class Server(socketserver.ForkingMixIn, socketserver.UnixStreamServer):
        max_children = 2

    # Allow only the owning UID and shared runner group (gid 1000) to connect.
    os.umask(0o007)
    Path(_RUNNER_SOCKET).unlink(missing_ok=True)
    with Server(_RUNNER_SOCKET, Handler) as server:
        server.serve_forever()

"""Production analyzer RPC. Only adapter identifiers and snapshot paths cross IPC."""

import os
import re
import signal
import socket
import socketserver
import time
from dataclasses import asdict
from pathlib import Path

from app.engines.analyzers import get_all_adapters
from app.engines.analyzers.base import AnalyzerResult
from app.engines.normalizer import NormalizedFinding
from app.intelligence.language_detector import detect_languages
from app.sandbox import MAX_RESULT, receive, send

SOCKET = "/ipc/analyze.sock"


def analyze(adapter, root, timeout):
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(timeout)
        sock.connect(SOCKET)
        send(sock, [adapter.name, str(root), timeout], 4096)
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
            r"/snapshots/(codeguard_(repo|sample)_[a-z0-9_]+/src(/[^/]+)?|rc_delta_[a-z0-9_]+)",
            str(root),
        )
        or not root.is_dir()
    ):
        raise ValueError("Invalid snapshot")
    return root


def _deadline(signum, frame):
    # Unwind the command wrapper so its finally block reaps the tool process group.
    raise TimeoutError("Analyzer RPC deadline reached")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            name, path, seconds = receive(self.request, 4096, time.monotonic() + 4)
            if type(seconds) is not int or not 1 <= seconds <= 3600:
                raise ValueError("Invalid timeout")
            signal.signal(signal.SIGALRM, _deadline)
            signal.alarm(seconds + 2)
            adapter = next(a for a in get_all_adapters() if a.name == name)
            root = snapshot(path)
            files = [
                p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()
            ]
            result = adapter.run(root, detect_languages(root, files), timeout=seconds)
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


if __name__ == "__main__":

    class Server(socketserver.ForkingMixIn, socketserver.UnixStreamServer):
        max_children = 2

    os.umask(0o077)
    Path(SOCKET).unlink(missing_ok=True)
    with Server(SOCKET, Handler) as server:
        server.serve_forever()

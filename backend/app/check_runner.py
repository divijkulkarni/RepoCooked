"""Local staging smoke test in a disposable, credential-free runner."""

import os
import socket

from app.core.config import Settings
from app.engines.ingestion import ingest_local_sample
from app.sandbox import run_job
from app.services import scan_service


def main():
    if os.getenv("RC_ISOLATED") != "1" or any(
        os.getenv(name)
        for name in (
            "SESSION_SECRET",
            "GITHUB_CLIENT_SECRET",
            "GROQ_API_KEY",
            "POSTGRES_PASSWORD",
        )
    ):
        raise RuntimeError("Expected the credential-free runner")
    if os.path.exists("/var/run/docker.sock"):
        raise RuntimeError("Unexpected Docker socket")
    for name in ("db", "backend", "worker"):
        try:
            socket.getaddrinfo(name, 8000)
        except socket.gaierror:
            continue
        raise RuntimeError("Unexpected service visibility")
    with socket.create_connection(("egress", 3128), 5) as proxy:
        proxy.sendall(b"CONNECT invalid.example:443 HTTP/1.1\r\n\r\n")
        if not proxy.recv(128).startswith(b"HTTP/1.1 403"):
            raise RuntimeError("Relay check failed")

    def fixture(*args, **kwargs):
        return ingest_local_sample(
            "vuln-python-app", settings=Settings(allow_local_samples=True)
        )

    scan_service.ingest_github_repository = fixture
    result = run_job(
        {
            "url": "https://github.com/example/sample",
            "branch": None,
            "tools": ["bandit"],
        }
    )
    if result["scan"]["status"] != "completed" or not result["rows"]:
        raise RuntimeError("Sample analysis failed")
    print(
        "PASS: runner configuration, service DNS separation, relay denial and offline sample"
    )


if __name__ == "__main__":
    main()

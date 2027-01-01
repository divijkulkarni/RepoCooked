"""One job per runner lifetime. Only bounded JSON crosses the Unix socket."""

import json
import os
import signal
import socket
import struct
import time

SOCKET = "/ipc/job.sock"
MAX_RESULT = 16 * 1024 * 1024
FIELDS = [
    "status",
    "progress_stage",
    "branch",
    "commit_sha",
    "overall_risk_score",
    "overall_severity",
    "total_findings",
    "files_scanned",
    "total_bytes",
    "severity_counts",
    "detected_languages",
    "analyzer_statuses",
    "intelligence_summary",
    "ml_summary",
    "error_message",
]


def send(sock, obj, limit=MAX_RESULT):
    data = json.dumps(obj, allow_nan=False, separators=(",", ":")).encode()
    if len(data) > limit:
        raise ValueError("Frame too large")
    sock.sendall(struct.pack("!I", len(data)) + data)


def receive(sock, limit, deadline):
    def read(n):
        data = bytearray()
        while len(data) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError()
            sock.settimeout(remaining)
            chunk = sock.recv(min(65536, n - len(data)))
            if not chunk:
                raise EOFError()
            data.extend(chunk)
        return data

    (size,) = struct.unpack("!I", read(4))
    if not 0 < size <= limit:
        raise ValueError("Invalid frame")
    return json.loads(read(size))


def run_job(job):
    from app.api.routes import get_scan
    from app.core.database import Base, SessionLocal, engine
    from app.models.entities import Repository, Scan
    from app.schemas.api import FindingResponse
    from app.services.scan_service import execute_scan_job

    if engine.url.get_backend_name() != "sqlite" or engine.url.database != ":memory:":
        raise RuntimeError("Expected isolated memory database")
    Base.metadata.create_all(engine)
    from app.services.incremental import snapshots

    snapshots.create(engine, checkfirst=True)
    with SessionLocal() as db:
        repo = Repository(name="job", owner="job", url=job["url"])
        scan = Scan(repository=repo, branch=job["branch"])
        db.add(scan)
        db.commit()
        execute_scan_job(scan.id, db_session=db, selected_analyzers=job["tools"])
        return {
            "scan": get_scan(scan.id, db).model_dump(mode="json"),
            "default_branch": repo.default_branch,
            "rows": [
                FindingResponse.model_validate(f).model_dump(mode="json")
                for f in scan.findings
            ],
        }


def main():
    if any(
        os.getenv(key)
        for key in (
            "SESSION_SECRET",
            "GITHUB_CLIENT_SECRET",
            "GITHUB_TOKEN",
            "GROQ_API_KEY",
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
        )
    ):
        raise RuntimeError("Unexpected credentials in runner")
    signal.signal(signal.SIGALRM, lambda *_: os._exit(124))
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    # Allow the Docker restart policy to initialize before a short first job.
    time.sleep(10)
    with socket.socket(socket.AF_UNIX) as client:
        while True:
            try:
                client.connect(SOCKET)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(1)
        # Worker sends a single request once a job is claimed.
        if not client.recv(1, socket.MSG_PEEK):
            return
        signal.alarm(310)
        job = receive(client, 8192, time.monotonic() + 10)
        result = run_job(job)
        client.settimeout(15)
        send(client, result)


if __name__ == "__main__":
    main()

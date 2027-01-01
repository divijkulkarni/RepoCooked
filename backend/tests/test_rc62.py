import io
import os
import uuid
import zipfile
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from asgi_client import TestClient

from app import worker
from app.api.routes import upload_scan_id
from app.core.config import get_settings
from app.core.database import SessionLocal, init_db
from app.core.security import SecurityValidationError
from app.engines import uploads
from app.main import app
from app.models.entities import Repository, Scan


@pytest.fixture
def spool(monkeypatch, tmp_path):
    init_db()
    monkeypatch.setenv("RC_UPLOAD_DIR", str(tmp_path))
    return tmp_path


def fixture():
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("main.py", "x = 2")
    return data.getvalue()


def test_preallocation_and_release(spool):
    with (spool / "file").open("xb") as out:
        uploads.reserve(out, 8192)
        assert out.tell() == 0 and os.fstat(out.fileno()).st_size >= 8192
        out.write(b"ab")
        out.truncate(2)
    assert (spool / "file").read_bytes() == b"ab"


def test_full_mount_rejects_before_queue(spool):
    with (
        TestClient(app) as client,
        patch.object(
            uploads.shutil, "disk_usage", return_value=SimpleNamespace(free=1)
        ),
    ):
        result = client.post(
            "/api/scans/zip",
            content=fixture(),
            headers={"Content-Type": "application/zip"},
        )
        assert result.status_code == 507
    assert not list(spool.glob("*.zip"))


@pytest.mark.parametrize(
    "size,status", [("bad", 400), ("1", 400), ("90000000", 413), ("65536", 400)]
)
def test_reject_invalid_size(spool, size, status):
    with TestClient(app) as client:
        r = client.post(
            "/api/scans/zip",
            content=fixture(),
            headers={"Content-Type": "application/zip", "Content-Length": size},
        )
        assert r.status_code == status
    assert not list(spool.glob("*.zip"))


def test_digest_mismatch(spool):
    key = uuid.uuid4().hex
    uploads.path_for(key).write_bytes(fixture())
    with pytest.raises(SecurityValidationError, match="changed"):
        uploads.ingest(key, get_settings(), "0" * 64)


@pytest.fixture
def queued(spool):
    token = uuid.uuid4().hex
    key = uuid.uuid4().hex
    sid = upload_scan_id(token)
    with SessionLocal.begin() as db:
        db.add(
            Scan(
                id=sid,
                status="queued",
                repository=Repository(
                    name="archive",
                    owner="uploads",
                    source_type="zip",
                    url="zip://" + key,
                ),
                job_options={"archive_key": key},
            )
        )
    yield token, sid, uploads.path_for(key)
    with SessionLocal.begin() as db:
        scan = db.get(Scan, sid)
        if scan.status == "queued":
            scan.status = "cancelled"


def test_maintenance_protects_waiting_files_and_detects_loss(queued):
    _, sid, path = queued
    stale = uploads.path_for(uuid.uuid4().hex)
    for f in (stale, path):
        f.write_bytes(fixture())
        os.utime(f, (1, 1))
    uploads.maintain()
    assert path.exists() and not stale.exists()
    path.unlink()
    uploads.maintain()
    with SessionLocal() as db:
        row = db.get(Scan, sid)
        assert row.status == "failed" and "Upload" in row.error_message


def test_expired_jobs_cannot_execute(queued):
    _, sid, path = queued
    path.write_bytes(fixture())
    with SessionLocal.begin() as db:
        db.get(Scan, sid).created_at = datetime.now(UTC) - timedelta(days=2)
    with patch("app.worker.subprocess.Popen") as spawn:
        worker.run(sid)
        spawn.assert_not_called()
    with SessionLocal() as db:
        assert db.get(Scan, sid).status == "failed"


def test_upload_token_cancellation_is_idempotent_and_scoped(queued):
    token, sid, path = queued
    path.write_bytes(fixture())
    url = f"/api/scans/zip/{token}/cancel"
    with TestClient(app) as client:
        with patch("app.api.routes.account", return_value="other"):
            assert client.post(url).status_code == 404
        assert path.exists()
        for _ in range(2):
            assert client.post(url).json() == {"id": sid, "status": "cancelled"}
        assert not path.exists()


def test_malformed_upload_token(spool):
    with TestClient(app) as client:
        assert client.post("/api/scans/zip/invalid/cancel").status_code == 400


def test_busy_postgres_worker_cannot_start_second_child():
    with (
        patch.object(worker.SessionLocal, "begin") as begin,
        patch.object(worker, "_run_one") as execute,
    ):
        guard = begin.return_value.__enter__.return_value
        guard.get_bind.return_value.dialect.name = "postgresql"
        guard.scalar.return_value = False
        worker.run("busy")
        execute.assert_not_called()


def test_only_abandon_missing_or_cancelled_child():
    assert worker.should_abort("cancelled") and worker.should_abort(None)
    for status in ["running", "completed", "partial", "failed"]:
        assert not worker.should_abort(status)


def test_worker_reclaims_only_generated_snapshot_trees(tmp_path):
    for name in [
        "codeguard_repo_a1b2_c34",
        "rc_delta_12345678",
        "keep",
        "codeguard_repo_other",
    ]:
        d = tmp_path / name
        d.mkdir()
        (d / "fixture").write_text("qa")
    worker.clean_snapshots(tmp_path)
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "codeguard_repo_other",
        "keep",
    ]

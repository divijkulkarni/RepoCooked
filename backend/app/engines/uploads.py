"""Private, single-use ZIP staging. Never trust a name from a multipart body."""

import asyncio
import hashlib
import os
import re
import shutil
import stat
import struct
import tempfile
import time
import uuid
import zipfile
import zlib
from pathlib import Path, PureWindowsPath
from threading import BoundedSemaphore

from fastapi import HTTPException
from starlette.concurrency import run_in_threadpool

from app.core.limits import scan_workspace
from app.core.security import SecurityValidationError
from app.engines.ingestion import (
    IngestedRepository,
    _make_ipc_readable,
    safe_extract_zip,
)

_slots = BoundedSemaphore(2)


def folder():
    base = Path(
        os.environ.get("RC_UPLOAD_DIR")
        or Path(tempfile.gettempdir()) / "repocooked-uploads"
    )
    base.mkdir(mode=0o700, exist_ok=True)
    if (
        base.is_symlink()
        or not base.is_dir()
        or (
            os.name != "nt"
            and (base.stat().st_uid != os.getuid() or base.stat().st_mode & 0o077)
        )
    ):
        raise OSError("Unsafe upload directory")
    return base


def path_for(key):
    if not re.fullmatch("[0-9a-f]{32}", key):
        raise SecurityValidationError("Invalid upload reference.")
    return folder() / (key + ".zip")


def remove(key):
    if key:
        try:
            path_for(key).unlink(missing_ok=True)
        except PermissionError:
            # Windows may hold an open handle during cancellation. The worker retries cleanup.
            pass


def sweep(ttl, protected=()):
    for path in folder().glob("*.zip"):
        try:
            if (
                re.fullmatch("[a-f0-9]{32}", path.stem)
                and path.stem not in protected
                and path.stat().st_mtime < time.time() - ttl
            ):
                path.unlink(missing_ok=True)
        except OSError:
            continue


def reserve(dest, expected):
    # Allocate blocks before consuming the body. Concurrent writers cannot
    # both rely on the same free-space observation.
    headroom = 2 << 20
    base = Path(dest.name).parent
    if shutil.disk_usage(base).free < expected + headroom:
        raise HTTPException(
            507, "ZIP staging is full. Retry after pending jobs finish."
        )
    if hasattr(os, "posix_fallocate"):
        os.posix_fallocate(dest.fileno(), 0, expected)
    else:
        block = bytes(min(expected, 256 << 10))
        for offset in range(0, expected, len(block)):
            dest.write(block[: expected - offset])
        dest.flush()
        dest.seek(0)
    if shutil.disk_usage(base).free < headroom:
        raise HTTPException(507, "ZIP staging has insufficient free space.")


def maintain():
    from datetime import UTC, datetime

    from sqlalchemy import select, update

    from app.core.database import SessionLocal
    from app.models.entities import Scan

    with SessionLocal.begin() as db:
        rows = db.execute(
            select(Scan.id, Scan.status, Scan.job_options).where(
                Scan.status.in_(["queued", "running"])
            )
        ).all()
        protected = set()
        for sid, status, opts in rows:
            key = (opts or {}).get("archive_key")
            if not key:
                continue
            protected.add(key)
            if status == "queued" and not path_for(key).is_file():
                db.execute(
                    update(Scan)
                    .where(Scan.id == sid, Scan.status == "queued")
                    .values(
                        status="failed",
                        completed_at=datetime.now(UTC),
                        progress_stage="Upload unavailable",
                        error_message="Staged ZIP missing after interruption. Upload the archive again.",
                    )
                )
        # Allow transfers (120s deadline) and committing requests to finish.
        sweep(3600, protected)


async def housekeeping():
    import logging

    from sqlalchemy.exc import SQLAlchemyError

    while True:
        try:
            await asyncio.to_thread(maintain)
        except (SQLAlchemyError, OSError, SecurityValidationError) as error:
            logging.getLogger(__name__).warning(
                "ZIP housekeeping deferred (%s)", type(error).__name__
            )
        await asyncio.sleep(60)


async def receive(request, cfg):
    if (
        request.headers.get("content-type", "").lower() != "application/zip"
        or request.headers.get("content-encoding", "identity") != "identity"
    ):
        raise HTTPException(415, "Send an unencoded ZIP file.")
    if not _slots.acquire(blocking=False):
        raise HTTPException(429, "Upload slots are busy. Try again shortly.")
    key = uuid.uuid4().hex
    stored = False
    path = None
    try:
        length = request.headers.get("content-length")
        if length is not None and not re.fullmatch(r"[0-9]{1,16}", length):
            raise HTTPException(400, "Invalid ZIP length.")
        expected = int(length) if length is not None else cfg.max_archive_bytes
        if expected < 22:
            raise HTTPException(400, "Empty or invalid ZIP.")
        if expected > cfg.max_archive_bytes:
            raise HTTPException(413, "ZIP exceeds the compressed size limit.")
        path = path_for(key)
        total = 0
        digest = hashlib.sha256()
        with path.open("xb") as dest:
            await run_in_threadpool(reserve, dest, expected)
            async with asyncio.timeout(120):
                async for block in request.stream():
                    total += len(block)
                    if total > expected:
                        raise HTTPException(
                            413, "ZIP exceeds the compressed size limit."
                        )
                    digest.update(block)
                    await run_in_threadpool(dest.write, block)
            if length is not None and total != expected:
                raise HTTPException(400, "Incomplete ZIP transfer.")
            dest.truncate(total)
        if total < 22:
            raise HTTPException(400, "Empty or invalid ZIP.")
        await run_in_threadpool(check_directory, path, cfg)
        stored = True
        return key, digest.hexdigest()
    except TimeoutError:
        raise HTTPException(408, "Upload deadline exceeded.") from None
    except SecurityValidationError as e:
        raise HTTPException(400, str(e)) from None
    except OSError:
        raise HTTPException(507, "Upload storage unavailable.") from None
    finally:
        _slots.release()
        if path and not stored:
            path.unlink(missing_ok=True)


def check_directory(path, cfg, *, github=False):
    # Bound the central directory before ZipFile allocates its member list.
    size = path.stat().st_size
    if size < 22 or size > cfg.max_archive_bytes:
        raise SecurityValidationError("Invalid archive size.")
    with path.open("rb") as f:
        if f.read(4) != b"PK\x03\x04":
            raise SecurityValidationError("A non-empty ZIP is required.")
        f.seek(-min(size, 65557), 2)
        tail = f.read()
    pos = tail.rfind(b"PK\x05\x06")
    if pos < 0 or len(tail) - pos < 22:
        raise SecurityValidationError("Missing ZIP directory.")
    disk, start, n, count, length, offset, comment = struct.unpack_from(
        "<4H2IH", tail, pos + 4
    )
    if (
        disk
        or start
        or n != count
        or not 0
        < count
        <= min(
            65534, max(20000, cfg.max_files * 8) if github else cfg.max_files * 2 + 80
        )
        or length > min(8 << 20, 1024 * count)
        or offset + length != size - len(tail) + pos
        or len(tail) - pos != 22 + comment
        or (pos >= 20 and tail[pos - 20 : pos - 16] == b"PK\x06\x07")
    ):
        raise SecurityValidationError("Unsupported, split or oversized ZIP directory.")
    # The trailer count itself is untrusted. Verify the actual number and
    # widths before ZipFile builds Python objects for each central record.
    with path.open("rb") as stream:
        stream.seek(offset)
        remaining = length
        for _ in range(count):
            header = stream.read(46)
            if len(header) != 46 or header[:4] != b"PK\x01\x02":
                raise SecurityValidationError("Malformed ZIP directory record.")
            name, extra, note, disk = struct.unpack_from("<4H", header, 28)
            width = name + extra + note
            remaining -= 46 + width
            if not name or disk or remaining < 0:
                raise SecurityValidationError("Invalid ZIP directory bounds.")
            stream.seek(width, 1)
        if remaining:
            raise SecurityValidationError("Inconsistent ZIP entry count.")
    return count


def validate(members, cfg):
    files = total = 0
    for info in members:
        parts = info.orig_filename.removesuffix("/").split("/")
        if (
            info.orig_filename != info.filename
            or "\\" in info.orig_filename
            or len(parts) > 80
            or len(info.filename) > 500
            or any(
                p in {"", ".", ".."}
                or p.endswith((" ", "."))
                or PureWindowsPath(p).is_reserved()
                or re.search(r'[:<>"|?*\x00-\x1f]', p)
                for p in parts
            )
        ):
            raise SecurityValidationError("Unsafe ZIP path or directory depth.")
        mode = stat.S_IFMT(info.external_attr >> 16)
        if (
            mode not in (0, stat.S_IFDIR if info.is_dir() else stat.S_IFREG)
            or info.flag_bits & 1
            or info.external_attr & 0x400
            or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
            or (info.is_dir() and info.file_size)
        ):
            raise SecurityValidationError(
                "Links, encrypted or unsupported ZIP entries are forbidden."
            )
        files += not info.is_dir()
        total += info.file_size
        if (
            files > cfg.max_files
            or info.file_size > cfg.max_file_bytes
            or total > cfg.max_extracted_bytes
        ):
            raise SecurityValidationError(
                "ZIP file count or extracted size exceeds limits."
            )
    if not files:
        raise SecurityValidationError("ZIP contains no files.")


def ingest(key, cfg, expected_digest=None):
    archive = path_for(key)
    temp = Path(tempfile.mkdtemp(dir=scan_workspace.get(), prefix="codeguard_repo_"))
    root = temp / "src"
    hashes, measurements, types = {}, {}, {}
    try:
        try:
            count = check_directory(archive, cfg)
            if expected_digest is not None:
                with archive.open("rb") as stream:
                    if (
                        hashlib.file_digest(stream, "sha256").hexdigest()
                        != expected_digest
                    ):
                        raise SecurityValidationError(
                            "Staged ZIP changed. Upload it again."
                        )
            with zipfile.ZipFile(archive) as z:
                members = z.infolist()
                if len(members) != count:
                    raise SecurityValidationError("Inconsistent ZIP directory.")
                validate(members, cfg)
                wrapper = (
                    all("/" in m.filename for m in members)
                    and len({m.filename.split("/")[0] for m in members}) == 1
                )
            paths, size, skips, reasons = safe_extract_zip(
                archive, root, cfg, hashes, measurements, types, strip_root=wrapper
            )
            if not paths:
                raise SecurityValidationError("No supported files in ZIP.")
            _make_ipc_readable(root)
            return IngestedRepository(
                root_dir=root,
                owner="uploads",
                name="archive",
                canonical_url="zip://archive",
                branch="main",
                file_paths=paths,
                total_bytes=size,
                skipped_files=skips,
                skipped_reasons=reasons,
                hashes=hashes,
                measurements=measurements,
                source_types=types,
            )
        except (
            zipfile.BadZipFile,
            UnicodeError,
            NotImplementedError,
            zlib.error,
            EOFError,
            FileExistsError,
            NotADirectoryError,
        ):
            raise SecurityValidationError("Invalid or damaged ZIP file.") from None
    except BaseException:
        shutil.rmtree(temp, ignore_errors=True)
        raise

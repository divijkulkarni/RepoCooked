"""Run in the existing worker lease. No analyzer subprocesses or advisory requests."""

import hashlib
import json
import time
from collections import Counter, defaultdict
from pathlib import Path

from sqlalchemy import select

from app.core.security import redact_secrets
from app.engines.exposure import context
from app.models.entities import Scan
from app.services.local_jobs import LostClaim

from .discovery import (
    CONFIG,
    LANG,
    LIBS,
    PROBE,
    PUBLIC_FILES,
    config_rows,
    discover_detailed,
    row,
)
from .knowledge import VERSION, summarize
from .models import Asset, Inventory

LIMIT = 3000
MAX_BYTES = 256 * 1024
SUPPORTED = set(LANG) | CONFIG | PUBLIC_FILES


def signature(cfg):
    import importlib.metadata as md

    from app.intelligence.ast_parser import _TS_LANGUAGES

    versions = sorted(
        (k, getattr(v, "abi_version", None), getattr(v, "semantic_version", None))
        for k, v in _TS_LANGUAGES.items()
    )
    key = hashlib.sha256(
        str(
            (
                VERSION,
                versions,
                md.version("tree-sitter"),
                cfg.max_files,
                cfg.max_file_bytes,
                cfg.local_excludes,
            )
        ).encode()
    )
    for p in sorted(Path(__file__).parent.glob("*.py")):
        key.update(p.read_bytes())
    key.update((Path(__file__).parents[1] / "engines/exposure.py").read_bytes())
    return key.hexdigest()


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def dependency_rows(deps):
    seen = set()
    for entry in deps["graph"]["nodes"] + deps["items"]:
        name = entry["name"].lower()
        if name not in LIBS:
            continue
        path = entry.get("lock") or entry.get("manifest")
        depth = entry.get("depth")
        role = (
            "declared"
            if "manifest" in entry
            else "direct"
            if depth == 1
            else "transitive"
            if depth
            else "unresolved depth"
        )
        if (name, path, role) not in seen:
            seen.add((name, path, role))
            yield dict(
                row(name, "dependency", None, role, "medium", "Manifest or lock entry"),
                path=redact_secrets(path),
            )


def _stream_large(file, size, expected, checkpoint):
    """Preserve the normal prefilter across blocks. Never fragment an AST."""
    config = file.suffix.lower() in CONFIG
    digest_state = hashlib.sha256()
    probe = False
    prefix = b""
    tail = b""
    remaining = size
    too_long = False

    def lines():
        nonlocal remaining, probe, prefix, tail, too_long
        pending = b""
        with file.open("rb") as stream:
            while remaining:
                checkpoint()
                chunk = stream.read(min(65536, remaining))
                if not chunk:
                    raise ValueError("truncated input")
                remaining -= len(chunk)
                digest_state.update(chunk)
                if not prefix:
                    prefix = chunk[:4096]
                if not probe:
                    probe = bool(PROBE.search(tail + chunk))
                    tail = chunk[-64:]
                if config and not too_long:
                    block = pending + chunk
                    # Hold a trailing CR so CRLF split across reads counts once.
                    last = max(
                        block.rfind(b"\n"), block.rfind(b"\r", 0, len(block) - 1)
                    )
                    pending = block[last + 1 :]
                    yield from block[: last + 1].splitlines()
                    if len(pending) > MAX_BYTES:
                        too_long = True
                        pending = b""
            if stream.read(1):
                raise ValueError("input grew")
            if pending:
                yield from pending.splitlines()

    sequence = lines()
    try:
        rows, gap = config_rows(sequence, checkpoint) if config else ([], None)
        # Finish verifying the digest even after hitting the observation cap.
        for _ in sequence:
            pass
    finally:
        sequence.close()
    if digest_state.hexdigest() != expected:
        raise ValueError("snapshot changed")
    if too_long or (probe and not config):
        return None
    return prefix, rows, gap


def analyze(db, scan, source, deps, cfg, stop, deadline):
    def checkpoint():
        if stop.is_set():
            raise LostClaim()
        if time.monotonic() > deadline:
            raise TimeoutError("Inventory deadline")

    checkpoint()
    key = signature(cfg)
    mode = scan.job_options.get("scan_mode", "auto")
    prior = (
        None
        if mode == "full"
        else db.execute(
            select(Inventory.scan_id, Inventory.snapshot)
            .join(Scan, Scan.id == Inventory.scan_id)
            .where(
                Scan.repository_id == scan.repository_id,
                Scan.branch == scan.branch,
                Scan.status == "completed",
                Scan.created_at < scan.created_at,
            )
            .order_by(Scan.created_at.desc())
            .limit(1)
        ).first()
    )
    cached = defaultdict(list)
    old = {}
    if (
        prior
        and isinstance(prior.snapshot, dict)
        and prior.snapshot.get("version") == key
    ):
        items = list(
            db.scalars(
                select(Asset.data)
                .where(Asset.scan_id == prior.scan_id)
                .order_by(Asset.ordinal)
            )
        )
        hashes = prior.snapshot.get("hashes")
        if isinstance(hashes, dict) and digest([hashes, items]) == prior.snapshot.get(
            "check"
        ):
            old = hashes
            for r in items:
                if r["kind"] != "dependency":
                    cached[r["path"]].append(r)
    paths = source.hashes
    candidates = [p for p in paths if Path(p).suffix.lower() in SUPPORTED]
    other = sum(
        Path(p).suffix.lower()
        in {
            ".rb",
            ".php",
            ".cs",
            ".kt",
            ".swift",
            ".scala",
            ".dart",
            ".lua",
            ".ex",
            ".exs",
        }
        for p in paths
    )
    results = []
    reused = checked = partial = 0
    verified = None
    gaps = Counter()
    limited = False
    complete = {}
    for path in candidates:
        checkpoint()
        gap = None
        safe = redact_secrets(path)
        same = safe == path and old.get(path) == paths[path]
        if same and mode == "auto":
            data = cached[path]
            reused += 1
        else:
            file = source.root_dir / path
            size = source.measurements.get(path, (None,))[0]
            try:
                if size is not None and size > MAX_BYTES:
                    streamed = None
                    if (
                        size <= min(cfg.max_file_bytes, 1024 * 1024)
                        and file.suffix.lower() not in PUBLIC_FILES
                    ):
                        streamed = _stream_large(file, size, paths[path], checkpoint)
                    if streamed is None:
                        gaps["oversized"] += 1
                        continue
                    raw, rows, gap = streamed
                else:
                    with file.open("rb") as stream:
                        raw = stream.read(MAX_BYTES + 1 if size is None else size + 1)
                    if (
                        len(raw) > MAX_BYTES
                        or hashlib.sha256(raw).hexdigest() != paths[path]
                    ):
                        gaps["changed"] += 1
                        continue
                    rows, gap = discover_detailed(path, raw, checkpoint)
            except (OSError, ValueError, RecursionError, UnicodeError):
                gaps["read_or_parser_error"] += 1
                continue
            origin = source.source_types.get(path, ("application",))[0]
            usage = (
                context(
                    path,
                    origin,
                    raw[:4096].decode("utf8", "ignore"),
                    getattr(source, "canonical_url", ""),
                )[0]
                if rows
                else ""
            )
            data = [dict(r, path=safe, usage=usage) for r in rows]
            if len(results) + len(data) > LIMIT:
                gap = (gap + "_and_" if gap else "") + "inventory_limit"
            if gap:
                partial += 1
                gaps[gap] += 1
            if same and mode == "verify":
                verified = verified is not False and not gap and cached[path] == data
        if not gap and safe == path and len(results) + len(data) <= LIMIT:
            complete[path] = paths[path]
        checked += 1
        results.extend(data)
        if len(results) >= LIMIT:
            limited = True
            break
    for r in dependency_rows(deps):
        checkpoint()
        if len(results) >= LIMIT:
            limited = True
            break
        results.append(r)
    results = results[:LIMIT]
    attempted = checked + sum(gaps.values()) - partial
    if attempted < len(candidates):
        gaps["not_attempted"] = len(candidates) - attempted
    stats = {
        "attempted": attempted,
        "fully_analyzed": checked - partial,
        "not_checked": len(candidates) - checked,
        "gap_reasons": dict(gaps),
        "eligible": len(candidates),
        "checked": checked,
        "partial": partial,
        "unsupported": other,
        "skipped": source.skipped_files,
        "skipped_reasons": source.skipped_reasons,
        "inventory_limit_reached": limited,
        "limited": limited or bool(gaps),
        "reused": reused,
        "verified": verified,
        "cache_version": key[:12],
        "removed": len(old.keys() - paths.keys()),
        "dependency_coverage": deps["graph"]["coverage"],
    }
    summary = summarize(results, stats)
    snapshot = None
    # Only fully processed files can be reused. Re-read every gap, even
    # for identical content. Never cache a globally truncated asset list.
    if not limited and len(paths) <= 10000:
        hashes = complete
        snapshot = {
            "version": key,
            "hashes": hashes,
            "check": digest([hashes, results]),
        }
    checkpoint()
    return summary, snapshot, results


def search_text(item):
    keys = (
        "usage",
        "parameter",
        "name",
        "role",
        "kind",
        "confidence",
        "evidence",
        "path",
    )
    return " ".join(str(item.get(k) or "") for k in keys).casefold()[:960]


def persist(db, scan, output):
    summary, snapshot, items = output
    inventory = db.get(Inventory, scan.id)
    inventory.summary = summary
    inventory.snapshot = snapshot
    for i, r in enumerate(items):
        db.add(
            Asset(
                scan_id=scan.id,
                ordinal=i,
                category=r["category"],
                search=search_text(r),
                data=r,
            )
        )

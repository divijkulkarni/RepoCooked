"""Last successfully committed static analysis snapshot, local only."""

import hashlib
import json
import os
import tempfile
import time
from dataclasses import asdict
from pathlib import Path
from shutil import copyfile

from sqlalchemy import JSON, Column, ForeignKey, MetaData, String, Table, delete, select

from app.core.limits import scan_workspace
from app.engines.analyzers.base import AnalyzerResult
from app.engines.normalizer import NormalizedFinding
from app.models.entities import Scan

snapshots = Table(
    "local_snapshots",
    MetaData(),
    Column(
        "scan_id", String(36), ForeignKey(Scan.id, ondelete="CASCADE"), primary_key=True
    ),
    Column("payload", JSON, nullable=False),
)
APP = Path(__file__).resolve().parents[1]
# Any non-source change invalidates all tools, including manifests and ignore files.
SOURCE = {
    ".py",
    ".pyw",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".php",
    ".java",
    ".go",
    ".c",
    ".cpp",
    ".rs",
    ".rb",
}
ELIGIBLE = {"ruff", "bandit", "semgrep", "gitleaks", "build-policy"}


def digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def signature(cfg, files, selected):
    h = hashlib.sha256()
    for path in sorted(APP.rglob("*")):
        if path.suffix in {".py", ".yml", ".yaml"}:
            h.update(str(path.relative_to(APP)).encode())
            h.update(path.read_bytes())
    inputs = {
        p: v
        for p, v in files.items()
        if Path(p).suffix.lower() not in SOURCE
        or Path(p).name.startswith(
            ("setup.", "conftest.", "vite.config.", "webpack.config.")
        )
    }
    return digest(
        [
            h.hexdigest(),
            inputs,
            sorted(selected or []),
            cfg.semgrep_config,
            cfg.max_file_bytes,
            cfg.max_snippet_lines,
            cfg.max_files,
            cfg.max_extracted_bytes,
            cfg.analyzer_timeout_seconds,
            cfg.tool_cpu_seconds,
            cfg.tool_memory_mb,
            cfg.tool_scratch_mb,
            cfg.scan_total_timeout_seconds,
            cfg.max_parsed_files,
            cfg.local_excludes,
            getattr(cfg, "sandbox_image", ""),
            getattr(cfg, "sandbox_mode", "auto"),
        ]
    )


def tool_key(adapter):
    if adapter.name == "build-policy":
        return "built-in"
    exe = adapter.executable()
    if not exe:
        return None
    st = Path(exe).stat()
    version = adapter.get_version()
    if not version or version == "Version unavailable":
        return None
    return digest([exe, version, st.st_size, st.st_mtime_ns])


def canonical(rows):
    return sorted(
        json.dumps(
            {
                k: v
                for k, v in asdict(r).items()
                if k not in ("context_info", "code_snippet")
            },
            sort_keys=True,
        )
        for r in rows
    )


class Plan:
    def __init__(self, db, scan, source, cfg, selected):
        self.cfg = cfg
        self.root = source.root_dir
        self.files = source.hashes
        self.mode = (scan.job_options or {}).get("scan_mode", "auto")
        self.enabled = (
            cfg.app_env != "production" and bool(self.files) and not cfg.semgrep_config
        )
        self.prior = {}
        self.tools = {}
        if self.enabled:
            self.key = signature(cfg, self.files, selected)
            self.prior = (
                db.scalar(
                    select(snapshots.c.payload)
                    .join(Scan, Scan.id == snapshots.c.scan_id)
                    .where(
                        Scan.repository_id == scan.repository_id,
                        Scan.branch == scan.branch,
                        Scan.status == "completed",
                        Scan.created_at < scan.created_at,
                    )
                    .order_by(Scan.created_at.desc(), Scan.id.desc())
                    .limit(1)
                )
                or {}
            )
        if (
            not isinstance(self.prior, dict)
            or not isinstance(self.prior.get("files", {}), dict)
            or not isinstance(self.prior.get("tools", {}), dict)
        ):
            self.prior = {}
        prev = self.prior.get("files", {})
        self.same = {p for p, h in self.files.items() if prev.get(p) == h}
        self.changed = self.files.keys() - self.same
        self.valid = (
            self.enabled and self.prior.get("key") == self.key and self.mode != "full"
        )
        self.summary = {
            "mode": self.mode,
            "baseline": self.prior.get("id"),
            "added": len(self.files.keys() - prev.keys()),
            "deleted": len(prev.keys() - self.files.keys()),
            "modified": len(self.changed & prev.keys()),
            "unchanged": len(self.same),
            "compatible": self.valid,
            "tools": self.tools,
        }

    def run(self, adapter, langs, timeout):
        start = time.monotonic()
        name = adapter.name

        def invoke(root):
            if self.cfg.sandbox_image:
                from app.engines.sandbox import isolated

                return isolated(adapter, root, self.cfg, timeout)
            if getattr(self.cfg, "sandbox_mode", "auto") == "docker":
                return AnalyzerResult(
                    adapter.name,
                    adapter.display_name,
                    adapter.target_languages,
                    "unavailable",
                    message="Docker sandbox mode requires SANDBOX_IMAGE. Failing closed.",
                    diagnostics={"isolation": "failed-closed"},
                )
            if os.getenv("RC_ANALYZER_IPC") == "1":
                from app.engines.runner import analyze

                try:
                    return analyze(adapter, root, timeout)
                except (OSError, EOFError, ValueError, KeyError, TypeError):
                    return AnalyzerResult(
                        adapter.name,
                        adapter.display_name,
                        adapter.target_languages,
                        "failed",
                        message="Isolated analyzer unavailable or timed out.",
                        diagnostics={"isolation": "failed-closed"},
                    )
            return adapter.run(root, langs, timeout=timeout)

        def full():
            return invoke(self.root)

        if not self.enabled or name not in ELIGIBLE:
            return full()
        prior = self.prior.get("tools", {}).get(name) if self.valid else None
        # Avoid a second version probe for the first run.
        if not prior:
            return full()
        if (
            self.changed
            and name in {"bandit", "ruff"}
            and not any(
                path.lower().endswith((".py", ".pyw", ".pyi")) for path in self.changed
            )
        ):
            return full()
        try:
            key = self.cfg.sandbox_image or tool_key(adapter)
        except OSError:
            return full()
        if (
            not key
            or not isinstance(prior, dict)
            or prior.get("key") != key
            or not isinstance(prior.get("rows"), list)
        ):
            return full()
        # Never split repository-wide checks or custom configurations.
        if name == "semgrep":
            from app.engines.analyzers.semgrep_adapter import (
                SUPPORTED_SEMGREP_LANGUAGES,
            )

            if not set(langs.get("by_language", {})) & SUPPORTED_SEMGREP_LANGUAGES:
                return full()
            rules = (APP / "engines/rules/codeguard-multi.yml").read_text(
                encoding="utf8"
            )
            if "mode:" in rules or "interfile" in rules or "join:" in rules:
                return full()
        if name in {"gitleaks", "build-policy"} and self.same != (
            self.files.keys() | self.prior["files"].keys()
        ):
            return full()
        if name in {"bandit", "ruff"} and "Python" not in langs.get("by_language", {}):
            return full()
        if prior.get("checksum") != digest(prior["rows"]) or "version" not in prior:
            return full()
        try:
            reused = [
                NormalizedFinding(**row)
                for row in prior["rows"]
                if row["file_path"] in self.same
            ]
        except (TypeError, KeyError, ValueError):
            return full()
        result = AnalyzerResult(
            name,
            adapter.display_name,
            adapter.target_languages,
            "completed",
            version=prior["version"],
            message="Reused validated static analysis.",
        )
        if self.changed:
            if (
                sum((self.root / p).stat().st_size for p in self.changed)
                > self.cfg.tool_scratch_mb << 20
            ):
                return full()
            with tempfile.TemporaryDirectory(
                dir=scan_workspace.get(), prefix="rc_delta_"
            ) as folder:
                target = Path(folder)
                if os.getenv("RC_ANALYZER_IPC") == "1" and os.name != "nt":
                    os.chmod(target, 0o750)
                for rel in sorted(self.changed):
                    if time.monotonic() - start >= timeout:
                        return AnalyzerResult(
                            name,
                            adapter.display_name,
                            adapter.target_languages,
                            "timeout",
                        )
                    path = target / rel
                    path.parent.mkdir(parents=True, exist_ok=True)
                    copyfile(self.root / rel, path)
                    if os.getenv("RC_ANALYZER_IPC") == "1" and os.name != "nt":
                        os.chmod(path, 0o640)
                        parent = path.parent
                        while parent != target:
                            os.chmod(parent, 0o750)
                            parent = parent.parent
                result = invoke(target)
                if result.status != "completed" or any(
                    f.file_path not in self.changed for f in result.findings
                ):
                    return full()
        result.findings.extend(reused)
        info = {"reused_findings": len(reused), "unchanged_files": len(self.same)}
        if self.mode == "verify":
            reference = full()
            info["verified"] = reference.status == "completed" and canonical(
                result.findings
            ) == canonical(reference.findings)
            result = reference
        self.tools[name] = info
        result.duration_seconds = time.monotonic() - start
        result.diagnostics["incremental"] = info
        result.message += f" {len(reused)} findings reused or cross-checked."
        return result

    def capture(self, results):
        self.saved = {}
        if not self.enabled:
            return
        for adapter, result in results:
            if (
                result.name not in ELIGIBLE
                or result.status != "completed"
                or len(result.findings) > 5000
            ):
                continue
            if any(f.file_path not in self.files for f in result.findings):
                continue
            if self.cfg.sandbox_image:
                key = self.cfg.sandbox_image
            elif result.name == "build-policy":
                key = "built-in"
            else:
                exe = adapter.executable()
                if not exe or not result.version:
                    continue
                try:
                    st = Path(exe).stat()
                except OSError:
                    continue
                key = digest([exe, result.version, st.st_size, st.st_mtime_ns])
            rows = []
            for f in result.findings:
                row = asdict(f)
                row.update(code_snippet="", context_info={})
                rows.append(row)
            self.saved[result.name] = {
                "key": key,
                "version": result.version,
                "rows": rows,
                "checksum": digest(rows),
            }

    def persist(self, db, scan):
        if not self.enabled or not self.saved or scan.status != "completed":
            return
        payload = {
            "id": scan.id,
            "key": self.key,
            "files": self.files,
            "tools": self.saved,
        }
        if len(json.dumps(payload)) > 16_000_000:
            self.summary["storage"] = "skipped size limit"
            return
        older = select(Scan.id).where(
            Scan.repository_id == scan.repository_id,
            Scan.branch == scan.branch,
            Scan.created_at < scan.created_at,
        )
        db.execute(delete(snapshots).where(snapshots.c.scan_id.in_(older)))
        db.execute(snapshots.insert().values(scan_id=scan.id, payload=payload))

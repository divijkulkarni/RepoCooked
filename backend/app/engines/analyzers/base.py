"""Base interface and availability helpers for static analyzer adapters."""

from __future__ import annotations

import re
import shutil
import site
import sys
import sysconfig
import tempfile
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.core.security import run_safe_subprocess
from app.engines.normalizer import NormalizedFinding


def resolve_cli_executable(binary_name: str) -> str | None:
    """Locate an analyzer executable in PATH or alongside the active Python venv Scripts/bin."""
    found = shutil.which(binary_name)
    if found:
        return found

    py_dir = Path(sys.executable).resolve().parent
    for candidate_name in (binary_name, f"{binary_name}.exe", f"{binary_name}.cmd"):
        candidate = py_dir / candidate_name
        if candidate.is_file():
            return str(candidate)
    # User installations on Windows put command shims outside the interpreter folder.
    if (
        sys.platform == "win32"
        and site.ENABLE_USER_SITE
        and binary_name in {"ruff", "bandit", "pip-audit"}
    ):
        directory = Path(sysconfig.get_path("scripts", scheme="nt_user"))
        shim = directory / f"{binary_name}.exe"
        if shim.is_file():
            return str(shim)
    return None


@dataclass
class AnalyzerResult:
    """Structured result emitted by each analyzer adapter run."""

    name: str
    display_name: str
    target_languages: list[str]
    status: str  # completed | unavailable | failed | timeout | skipped | not_applicable
    findings: list[NormalizedFinding] = field(default_factory=list)
    version: str | None = None
    duration_seconds: float = 0.0
    message: str = ""
    diagnostics: dict = field(default_factory=dict)

    def to_status_dict(self) -> dict:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "target_languages": self.target_languages,
            "status": self.status,
            "version": self.version,
            "findings_count": len(self.findings),
            "duration_seconds": round(self.duration_seconds, 3),
            "message": self.message,
            "diagnostics": self.diagnostics,
        }


class AnalyzerAdapter(ABC):
    """Abstract adapter contract for a real static analysis CLI tool."""

    name: str
    display_name: str
    binary_name: str
    target_languages: list[str]

    def executable(self) -> str | None:
        return resolve_cli_executable(self.binary_name)

    def is_available(self) -> bool:
        return self.executable() is not None

    def get_version(self) -> str | None:
        exe = self.executable()
        if not exe:
            return None
        with tempfile.TemporaryDirectory(prefix="rc_ver_") as empty_dir:
            outcome = run_safe_subprocess([exe, "--version"], cwd=empty_dir, timeout=10)
        if outcome.returncode != 0 or outcome.timed_out or outcome.error:
            return None
        raw = (outcome.stdout or outcome.stderr or "").strip()
        if not raw:
            return None
        # Match the tool's own version, never numbers embedded in installation paths.
        version = r"v?(\d+\.\d+(?:\.\d+)?(?:[-+][\w.-]+)?)"
        tool = re.escape(self.binary_name)
        for line in raw.splitlines():
            label = line.strip().replace("\\", "/").rsplit("/", 1)[-1]
            match = re.fullmatch(
                r"(?:"
                + tool
                + r"(?:\.exe)?|__main__\.py)(?:,?\s+version)?\s+"
                + version
                + r"(?:\s+\(.*\))?",
                label,
                re.IGNORECASE,
            )
            if match:
                return match.group(1)
            match = re.fullmatch(version, line.strip())
            if match:
                return match.group(1)
        return "Version unavailable"

    @abstractmethod
    def run(
        self,
        repo_path: Path,
        detected_languages: dict[str, Any],
        timeout: int = 120,
    ) -> AnalyzerResult:
        """Execute the analyzer against repo_path and return normalized findings."""

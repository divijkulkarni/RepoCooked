"""Ruff Python code-quality & security (S-rules) analyzer adapter."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, ClassVar

from app.core.security import run_safe_subprocess
from app.engines.analyzers.base import AnalyzerAdapter, AnalyzerResult
from app.engines.normalizer import NormalizedFinding, normalize_relative_path

_RUFF_CWE_HINTS: dict[str, tuple[str, str]] = {
    "S102": ("CWE-94", "high"),
    "S105": ("CWE-798", "high"),
    "S106": ("CWE-798", "high"),
    "S107": ("CWE-798", "medium"),
    "S108": ("CWE-377", "medium"),
    "S301": ("CWE-502", "high"),
    "S307": ("CWE-94", "high"),
    "S324": ("CWE-328", "medium"),
    "S501": ("CWE-295", "high"),
    "S506": ("CWE-502", "high"),
    "S602": ("CWE-78", "high"),
    "S605": ("CWE-78", "high"),
    "S608": ("CWE-89", "high"),
}


def parse_ruff_json(raw_json: str | list, repo_root: Path) -> list[NormalizedFinding]:
    """Parse Ruff JSON output into canonical NormalizedFinding records."""
    items = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
    if not isinstance(items, list):
        return []

    findings: list[NormalizedFinding] = []
    root_str = str(repo_root)

    for item in items:
        code = str(item.get("code") or "RUFF")
        message = str(item.get("message") or code).strip()
        filename = normalize_relative_path(str(item.get("filename") or ""), root_str)
        loc = item.get("location") or {}
        end_loc = item.get("end_location") or loc
        start_line = int(loc.get("row") or 1)
        end_line = int(end_loc.get("row") or start_line)
        fix = item.get("fix") or {}
        fix_msg = str(fix.get("message") or "").strip() if isinstance(fix, dict) else ""

        is_security = code.startswith("S")
        cwe_id, default_sev = _RUFF_CWE_HINTS.get(
            code, (None, "medium" if is_security else "low")
        )
        is_secret = code in {"S105", "S106", "S107"}

        remediation = fix_msg or (
            f"Address Ruff rule {code}. Consult https://docs.astral.sh/ruff/rules/{code}/ for remediation guidance."
        )

        finding = NormalizedFinding(
            rule_id=f"ruff.{code}",
            title=f"{code}: {message[:110]}",
            description=message,
            file_path=filename,
            start_line=start_line,
            end_line=end_line,
            severity=default_sev,
            confidence="high" if code.startswith(("F", "E9")) else "medium",
            analyzer="ruff",
            evidence=message
            if not is_secret
            else f"Hardcoded secret pattern flagged by Ruff {code} (redacted).",
            cwe_id=cwe_id,
            remediation=remediation,
            category="secret"
            if is_secret
            else ("security" if is_security else "quality"),
            is_secret=is_secret,
        ).finalize()
        findings.append(finding)

    return findings


class RuffAdapter(AnalyzerAdapter):
    """Code quality and flake8-bandit security adapter for Python using Ruff."""

    name = "ruff"
    display_name = "Ruff"
    binary_name = "ruff"
    target_languages: ClassVar[list[str]] = ["Python"]

    def run(
        self,
        repo_path: Path,
        detected_languages: dict[str, Any],
        timeout: int = 120,
    ) -> AnalyzerResult:
        lang_names = set((detected_languages or {}).get("by_language", {}).keys())
        if "by_language" in detected_languages and "Python" not in lang_names:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="not_applicable",
                message="No Python files detected.",
            )

        exe = self.executable()
        if not exe:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="unavailable",
                message="Ruff CLI is not installed on this host.",
            )

        cmd = [
            exe,
            "check",
            str(repo_path),
            "--output-format",
            "json",
            "--select",
            "S,B,F,E9",
            "--exit-zero",
            "--no-cache",
            "--isolated",
            "--no-respect-gitignore",
            "--exclude",
            ".git,node_modules,venv,.venv,__pycache__,dist,build",
        ]
        t0 = time.perf_counter()
        version = self.get_version()
        outcome = run_safe_subprocess(
            cmd,
            cwd=repo_path,
            timeout=timeout,
            read_only_dirs=[repo_path],
            allow_network=False,
        )
        duration = time.perf_counter() - t0

        if outcome.timed_out:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="timeout",
                version=version,
                duration_seconds=duration,
                message=f"Ruff timed out after {timeout}s.",
            )

        if outcome.error:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="failed",
                version=version,
                duration_seconds=duration,
                message=f"Ruff failed: {outcome.error[:250]}",
            )

        try:
            if outcome.returncode != 0:
                raise ValueError(f"Unexpected exit status {outcome.returncode}")
            payload = json.loads(outcome.stdout)
            if not isinstance(payload, list):
                raise TypeError("Incomplete analyzer output or reported scan errors")
            findings = parse_ruff_json(payload, repo_path)
        except (json.JSONDecodeError, ValueError, TypeError) as exc:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="failed",
                version=version,
                duration_seconds=duration,
                message=f"Failed to parse Ruff JSON output: {exc}",
            )

        return AnalyzerResult(
            name=self.name,
            display_name=self.display_name,
            target_languages=self.target_languages,
            status="completed",
            findings=findings,
            version=version,
            duration_seconds=duration,
            message=f"Checked Python quality & S-rules ({len(findings)} findings).",
        )

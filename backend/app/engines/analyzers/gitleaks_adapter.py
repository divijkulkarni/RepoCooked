"""Gitleaks secret detection adapter with immediate value redaction."""

from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path
from typing import Any, ClassVar

from app.core.limits import scan_workspace
from app.core.security import mask_secret_value, run_safe_subprocess
from app.engines.analyzers.base import AnalyzerAdapter, AnalyzerResult
from app.engines.normalizer import NormalizedFinding, normalize_relative_path


def parse_gitleaks_json(raw_json: str, repo_root: Path) -> list[NormalizedFinding]:
    """Parse Gitleaks JSON output and IMMEDIATELY redact every detected secret value."""
    text = (raw_json or "").strip()
    if not text:
        raise ValueError("Empty report")
    if text == "null":
        return []
    if not text.startswith("["):
        raise ValueError("Expected a JSON report array")
    items = json.loads(text)
    if any(not isinstance(item, dict) for item in items):
        raise ValueError("Invalid Gitleaks record")

    findings: list[NormalizedFinding] = []
    root_str = str(repo_root)

    for item in items:
        rule_id = str(item.get("RuleID") or "secret-detected")
        description = str(
            item.get("Description") or f"Potential secret detected ({rule_id})."
        ).strip()
        raw_secret = str(item.get("Secret") or "")
        raw_match = str(item.get("Match") or "")
        file_path = normalize_relative_path(str(item.get("File") or ""), root_str)
        start_line = int(item.get("StartLine") or 1)
        end_line = int(item.get("EndLine") or start_line)

        masked = mask_secret_value(raw_secret or raw_match)
        evidence = (
            f"Rule '{rule_id}' matched a credential-like value (redacted: {masked})."
        )

        finding = NormalizedFinding(
            rule_id=f"gitleaks.{rule_id}",
            title=f"Exposed Secret: {rule_id.replace('-', ' ').title()}",
            description=f"{description} Raw secret values are redacted immediately and never sent to external AI providers.",
            file_path=file_path,
            start_line=start_line,
            end_line=end_line,
            severity="critical",
            confidence="high",
            analyzer="gitleaks",
            evidence=evidence,
            code_snippet="",  # Never persist raw lines containing secrets
            cwe_id="CWE-798",
            owasp_category="A07:2021 - Identification and Authentication Failures",
            remediation=(
                "1. Immediately revoke and rotate the exposed credential.\n"
                "2. Remove the secret from source control and git history (e.g., git filter-repo).\n"
                "3. Move secrets to environment variables or a dedicated secrets manager."
            ),
            category="secret",
            is_secret=True,
        ).finalize(raw_secret_to_mask=raw_secret or raw_match)
        findings.append(finding)

    return findings


class GitleaksAdapter(AnalyzerAdapter):
    """Secret detection adapter using Gitleaks CLI."""

    name = "gitleaks"
    display_name = "Gitleaks"
    binary_name = "gitleaks"
    target_languages: ClassVar[list[str]] = ["All"]

    def get_version(self) -> str | None:
        exe = self.executable()
        if not exe:
            return None
        with tempfile.TemporaryDirectory(prefix="rc_ver_") as empty_dir:
            outcome = run_safe_subprocess([exe, "version"], cwd=empty_dir, timeout=10)
        if outcome.returncode != 0 or outcome.timed_out or outcome.error:
            return None
        raw = (outcome.stdout or outcome.stderr or "").strip()
        return raw.splitlines()[0][:80] if raw else None

    def run(
        self,
        repo_path: Path,
        detected_languages: dict[str, Any],
        timeout: int = 120,
    ) -> AnalyzerResult:
        exe = self.executable()
        if not exe:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="unavailable",
                message="Gitleaks CLI is not installed on this host.",
            )

        t0 = time.perf_counter()
        version = self.get_version()
        with tempfile.TemporaryDirectory(
            dir=scan_workspace.get(), prefix="codeguard_gl_"
        ) as tmp_dir:
            report_path = Path(tmp_dir) / "report.json"
            # Gitleaks v8.19+ uses `dir`; older v8 uses `detect --no-git`
            cmd_primary = [
                exe,
                "dir",
                str(repo_path),
                "--report-format",
                "json",
                "--report-path",
                str(report_path),
                "--exit-code",
                "0",
                "--no-banner",
                "--redact",
            ]
            outcome = run_safe_subprocess(
                cmd_primary,
                cwd=report_path.parent,
                timeout=timeout,
                read_only_dirs=[repo_path],
                writable_dirs=[report_path.parent],
                allow_network=False,
            )

            if outcome.timed_out:
                return AnalyzerResult(
                    name=self.name,
                    display_name=self.display_name,
                    target_languages=self.target_languages,
                    status="timeout",
                    version=version,
                    duration_seconds=time.perf_counter() - t0,
                    message=f"Gitleaks timed out after {timeout}s.",
                )

            # A runtime failure is not evidence of a legacy CLI. Retrying a
            # failed scan as detect would discard the original exit status.
            if (
                outcome.returncode != 0
                and not outcome.error
                and not report_path.exists()
                and 'unknown command "dir"' in outcome.stderr.lower()
            ):
                cmd_legacy = [
                    exe,
                    "detect",
                    "--source",
                    str(repo_path),
                    "--no-git",
                    "--report-format",
                    "json",
                    "--report-path",
                    str(report_path),
                    "--exit-code",
                    "0",
                    "--redact",
                ]
                outcome = run_safe_subprocess(
                    cmd_legacy,
                    cwd=report_path.parent,
                    timeout=timeout,
                    read_only_dirs=[repo_path],
                    writable_dirs=[report_path.parent],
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
                    message=f"Gitleaks timed out after {timeout}s.",
                )

            if (
                outcome.returncode != 0
                or outcome.error
                or not report_path.is_file()
                or report_path.stat().st_size > 15 * 1024 * 1024
            ):
                # Emit only fixed classifications. stderr and tool errors can
                # contain secrets, untrusted paths or repository contents.
                reason = "nonzero exit"
                if outcome.error:
                    reason = "runner error"
                elif (
                    "failed to reserve" in outcome.stderr
                    or "out of memory" in outcome.stderr
                    or "cannot allocate memory" in outcome.stderr
                ):
                    reason = "memory reservation failed"
                elif (
                    "failed to create new OS thread" in outcome.stderr
                    or "pthread_create failed" in outcome.stderr
                ):
                    reason = "thread creation failed"
                elif not report_path.is_file():
                    reason = "report missing"
                elif report_path.stat().st_size > 15 * 1024 * 1024:
                    reason = "report exceeds size limit"
                return AnalyzerResult(
                    name=self.name,
                    display_name=self.display_name,
                    target_languages=self.target_languages,
                    status="failed",
                    version=version,
                    duration_seconds=duration,
                    message=(
                        f"Gitleaks {reason} (exit {outcome.returncode}, "
                        f"{duration:.2f}s elapsed, {timeout}s timeout)."
                    ),
                )

            try:
                raw_json = report_path.read_text(encoding="utf-8", errors="replace")
                findings = parse_gitleaks_json(raw_json, repo_path)
            except (ValueError, TypeError, OverflowError, RecursionError):
                return AnalyzerResult(
                    name=self.name,
                    display_name=self.display_name,
                    target_languages=self.target_languages,
                    status="failed",
                    version=version,
                    duration_seconds=duration,
                    message="Failed to parse Gitleaks report. Check the report schema.",
                )

        return AnalyzerResult(
            name=self.name,
            display_name=self.display_name,
            target_languages=self.target_languages,
            status="completed",
            findings=findings,
            version=version,
            duration_seconds=duration,
            message=f"Scanned for exposed secrets ({len(findings)} redacted findings).",
        )

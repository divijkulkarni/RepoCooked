"""pip-audit Python dependency vulnerability adapter (never installs repo packages)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, ClassVar

from app.core.security import run_safe_subprocess
from app.engines.analyzers.base import AnalyzerAdapter, AnalyzerResult
from app.engines.normalizer import NormalizedFinding, normalize_relative_path


def parse_pip_audit_json(raw_json: str, manifest_rel_path: str) -> list[NormalizedFinding]:
    """Parse pip-audit JSON output into canonical NormalizedFinding records."""
    data = json.loads(raw_json)
    deps = data.get("dependencies", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
    findings: list[NormalizedFinding] = []

    for dep in deps:
        pkg = str(dep.get("name") or "unknown")
        version = str(dep.get("version") or "unknown")
        vulns = dep.get("vulns") or []
        for vuln in vulns:
            vuln_id = str(vuln.get("id") or "ADVISORY")
            description = str(vuln.get("description") or f"Known vulnerability in {pkg}=={version}.").strip()
            fix_versions = vuln.get("fix_versions") or []
            fix_str = ", ".join(str(v) for v in fix_versions[:5]) if fix_versions else "Check upstream advisory for patched release."
            aliases = vuln.get("aliases") or []
            cve_label = next((a for a in aliases if str(a).startswith("CVE-")), vuln_id)

            remediation = (
                f"Upgrade '{pkg}' from {version} to {fix_str}."
                if fix_versions
                else f"Review advisory {vuln_id} ({cve_label}) for '{pkg}=={version}' and upgrade or replace the dependency."
            )

            finding = NormalizedFinding(
                rule_id=f"pip-audit.{vuln_id}",
                title=f"Vulnerable Python Package: {pkg}=={version} ({cve_label})",
                description=description[:2000],
                file_path=manifest_rel_path,
                start_line=1,
                end_line=1,
                severity="high",
                confidence="high",
                analyzer="pip-audit",
                evidence=f"Package {pkg}=={version} matched advisory {vuln_id}. Fix versions: {fix_str}",
                cwe_id="CWE-1035",
                owasp_category="A06:2021 - Vulnerable and Outdated Components",
                remediation=remediation,
                category="dependency",
            ).finalize()
            findings.append(finding)

    return findings


class PipAuditAdapter(AnalyzerAdapter):
    """Dependency audit adapter for Python requirements files (read-only advisory lookup)."""

    name = "pip-audit"
    display_name = "pip-audit"
    binary_name = "pip-audit"
    target_languages: ClassVar[list[str]] = ["Python"]

    def run(
        self,
        repo_path: Path,
        detected_languages: dict[str, Any],
        timeout: int = 120,
    ) -> AnalyzerResult:
        req_files = [
            p
            for p in sorted(repo_path.rglob("requirements*.txt"))
            if p.is_file() and "node_modules" not in p.parts and ".venv" not in p.parts
        ][:5]

        if not req_files:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="not_applicable",
                message="No requirements*.txt manifests found.",
            )

        exe = self.executable()
        if not exe:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="unavailable",
                message="pip-audit CLI is not installed on this host.",
            )

        t0 = time.perf_counter()
        version = self.get_version()
        all_findings: list[NormalizedFinding] = []
        errors: list[str] = []
        timed_out = False

        per_file_timeout = max(20, timeout // len(req_files))
        for req in req_files:
            rel = normalize_relative_path(str(req), str(repo_path))
            # --no-deps --disable-pip ensures we never install packages or run setup.py
            cmd = [
                exe,
                "-r",
                str(req),
                "--format",
                "json",
                "--no-deps",
                "--disable-pip",
                "--progress-spinner",
                "off",
            ]
            outcome = run_safe_subprocess(cmd, cwd=repo_path, timeout=per_file_timeout)
            if outcome.timed_out:
                timed_out = True
                errors.append(f"{rel}: timed out")
                continue
            if outcome.error:
                errors.append(f"{rel}: {outcome.error[:120]}")
                continue
            if outcome.stdout.strip():
                try:
                    all_findings.extend(parse_pip_audit_json(outcome.stdout, rel))
                except (json.JSONDecodeError, ValueError) as exc:
                    errors.append(f"{rel}: invalid JSON ({exc})")
            elif outcome.returncode not in (0, 1):
                errors.append(f"{rel}: {(outcome.stderr or 'lookup failed')[:160]}")

        duration = time.perf_counter() - t0
        if timed_out and not all_findings:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="timeout",
                version=version,
                duration_seconds=duration,
                message="; ".join(errors),
            )

        if errors and not all_findings:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="failed",
                version=version,
                duration_seconds=duration,
                message=f"pip-audit could not complete lookup (offline or unpinned deps): {'; '.join(errors)[:260]}",
            )

        msg = f"Audited {len(req_files)} requirements file(s) ({len(all_findings)} vulnerabilities)."
        if errors:
            msg += f" Partial warnings: {'; '.join(errors)[:160]}"
        return AnalyzerResult(
            name=self.name,
            display_name=self.display_name,
            target_languages=self.target_languages,
            status="completed",
            findings=all_findings,
            version=version,
            duration_seconds=duration,
            message=msg,
        )

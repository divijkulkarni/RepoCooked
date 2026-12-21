"""npm audit Node.js dependency adapter (uses --package-lock-only --ignore-scripts)."""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path
from typing import Any, ClassVar

from app.core.security import run_safe_subprocess
from app.engines.analyzers.base import AnalyzerAdapter, AnalyzerResult
from app.engines.normalizer import NormalizedFinding, normalize_relative_path


def parse_npm_audit_json(raw_json: str, lockfile_rel_path: str) -> list[NormalizedFinding]:
    """Parse npm audit JSON (v7+ vulnerabilities schema & legacy advisories schema)."""
    data = json.loads(raw_json)
    findings: list[NormalizedFinding] = []

    vulns = data.get("vulnerabilities")
    if isinstance(vulns, dict):
        for pkg_name, info in vulns.items():
            if not isinstance(info, dict):
                continue
            severity = str(info.get("severity") or "medium")
            rng = str(info.get("range") or "*")
            via_list = info.get("via") or []
            advisory_titles: list[str] = []
            cwe_id: str | None = None
            adv_url = ""
            for v in via_list:
                if isinstance(v, dict):
                    if v.get("title"):
                        advisory_titles.append(str(v["title"]))
                    cwes = v.get("cwe") or []
                    if not cwe_id and isinstance(cwes, list) and cwes:
                        cwe_id = str(cwes[0])
                    if not adv_url and v.get("url"):
                        adv_url = str(v["url"])
                elif isinstance(v, str):
                    advisory_titles.append(f"via transitive dependency '{v}'")

            fix_available = info.get("fixAvailable")
            if isinstance(fix_available, dict):
                remediation = (
                    f"Update '{fix_available.get('name', pkg_name)}' to version "
                    f"{fix_available.get('version', 'latest')}."
                )
            elif fix_available is True:
                remediation = f"Upgrade '{pkg_name}' to a patched release matching a safe semver range."
            else:
                remediation = f"No automated fix declared; review advisory for '{pkg_name}' ({rng}) and consider replacing it."

            summary = "; ".join(advisory_titles[:3]) or f"Vulnerable dependency range {rng}"
            rule_suffix = pkg_name.replace("/", "_").replace("@", "")
            finding = NormalizedFinding(
                rule_id=f"npm-audit.{rule_suffix}",
                title=f"Vulnerable npm Package: {pkg_name} ({rng})",
                description=f"{summary}. {('Advisory: ' + adv_url) if adv_url else ''}".strip(),
                file_path=lockfile_rel_path,
                start_line=1,
                end_line=1,
                severity=severity,
                confidence="high",
                analyzer="npm-audit",
                evidence=f"Package '{pkg_name}' ({rng}) flagged by npm audit: {summary[:400]}",
                cwe_id=cwe_id or "CWE-1035",
                owasp_category="A06:2021 - Vulnerable and Outdated Components",
                remediation=remediation,
                category="dependency",
            ).finalize()
            findings.append(finding)

    return findings


class NpmAuditAdapter(AnalyzerAdapter):
    """Dependency audit adapter for Node.js lockfiles without installing packages."""

    name = "npm-audit"
    display_name = "npm audit"
    binary_name = "npm"
    target_languages: ClassVar[list[str]] = ["JavaScript", "TypeScript"]

    def executable(self) -> str | None:
        if os.name == "nt":
            found = shutil.which("npm.cmd")
            if found:
                return found
        return shutil.which("npm")

    def run(
        self,
        repo_path: Path,
        detected_languages: dict[str, Any],
        timeout: int = 120,
    ) -> AnalyzerResult:
        lockfiles = [
            p
            for p in sorted(repo_path.rglob("package-lock.json"))
            if p.is_file() and "node_modules" not in p.parts
        ][:3]
        if not lockfiles:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="not_applicable",
                message="No package-lock.json found (npm audit requires a lockfile for safe offline-style package-lock-only auditing).",
            )

        exe = self.executable()
        if not exe:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="unavailable",
                message="npm CLI is not installed on this host.",
            )

        t0 = time.perf_counter()
        version = self.get_version()
        all_findings: list[NormalizedFinding] = []
        errors: list[str] = []

        per_timeout = max(20, timeout // len(lockfiles))
        for lockfile in lockfiles:
            rel = normalize_relative_path(str(lockfile), str(repo_path))
            cmd = [exe, "audit", "--json", "--package-lock-only", "--ignore-scripts"]
            outcome = run_safe_subprocess(cmd, cwd=lockfile.parent, timeout=per_timeout)
            if outcome.timed_out:
                errors.append(f"{rel}: timed out")
                continue
            if outcome.error:
                errors.append(f"{rel}: {outcome.error[:120]}")
                continue
            if outcome.stdout.strip():
                try:
                    parsed = json.loads(outcome.stdout)
                    if isinstance(parsed, dict) and parsed.get("error"):
                        err_summary = str((parsed["error"] or {}).get("summary") or "npm audit error")
                        errors.append(f"{rel}: {err_summary[:140]}")
                    else:
                        all_findings.extend(parse_npm_audit_json(outcome.stdout, rel))
                except (json.JSONDecodeError, ValueError) as exc:
                    errors.append(f"{rel}: invalid JSON ({exc})")
            else:
                errors.append(f"{rel}: {(outcome.stderr or 'no audit output')[:140]}")

        duration = time.perf_counter() - t0
        if errors and not all_findings:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="failed",
                version=version,
                duration_seconds=duration,
                message=f"npm audit could not complete: {'; '.join(errors)[:260]}",
            )

        msg = f"Audited {len(lockfiles)} lockfile(s) ({len(all_findings)} vulnerabilities)."
        if errors:
            msg += f" Warnings: {'; '.join(errors)[:160]}"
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

"""pip-audit Python dependency vulnerability adapter (never installs repo packages)."""

from __future__ import annotations

import json
import re
import tempfile
import time
from pathlib import Path
from typing import Any, ClassVar

from app.core.limits import sandbox_policy, scan_workspace
from app.core.security import run_safe_subprocess
from app.engines.analyzers.base import AnalyzerAdapter, AnalyzerResult
from app.engines.normalizer import NormalizedFinding, normalize_relative_path


def parse_pip_audit_json(
    raw_json: str | dict | list, manifest_rel_path: str
) -> list[NormalizedFinding]:
    """Parse pip-audit JSON output into canonical NormalizedFinding records."""
    data = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
    deps = (
        data.get("dependencies", [])
        if isinstance(data, dict)
        else (data if isinstance(data, list) else [])
    )
    findings: list[NormalizedFinding] = []

    for dep in deps:
        pkg = str(dep.get("name") or "unknown")
        version = str(dep.get("version") or "unknown")
        vulns = dep.get("vulns") or []
        for vuln in vulns:
            vuln_id = str(vuln.get("id") or "ADVISORY")
            description = str(
                vuln.get("description") or f"Known vulnerability in {pkg}=={version}."
            ).strip()
            fix_versions = vuln.get("fix_versions") or []
            fix_str = (
                ", ".join(str(v) for v in fix_versions[:5])
                if fix_versions
                else "Check upstream advisory for patched release."
            )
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
        ]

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

        if len(req_files) > 5:
            errors.append("Manifest limit reached (5)")
            req_files = req_files[:5]
        per_file_timeout = max(1, timeout // len(req_files))
        completed = 0
        for req in req_files:
            rel = normalize_relative_path(str(req), str(repo_path))
            pins = []
            ignored = 0
            constraints = {}
            bare = []
            files = 0
            exact = re.compile(
                r"([a-zA-Z0-9][\w.-]*)(?:\[[\w,.-]+\])?\s*==\s*([0-9][\w.+!-]*)",
                re.ASCII,
            )
            for raw in req.read_text(encoding="utf8", errors="replace").splitlines():
                line = raw.partition("#")[0].strip()
                if not line:
                    continue
                match = exact.fullmatch(line)
                directive = re.fullmatch(
                    r"(?:-c\s+|--constraint(?:=|\s+))(constraints[\w.-]*\.txt)",
                    line,
                    re.ASCII,
                )
                if match:
                    pins.append("==".join(match.groups()))
                elif directive and files < 3:
                    files += 1
                    path = req.with_name(directive[1])
                    if (
                        path.is_symlink()
                        or not path.is_file()
                        or not path.resolve().is_relative_to(repo_path.resolve())
                        or path.stat().st_size > 262144
                    ):
                        ignored += 1
                        continue
                    for entry in path.read_text(
                        encoding="utf8", errors="replace"
                    ).splitlines():
                        value = entry.partition("#")[0].strip()
                        if not value:
                            continue
                        pin = exact.fullmatch(value)
                        if pin:
                            constraints.setdefault(pin[1].lower(), set()).add(pin[2])
                        else:
                            ignored += 1
                elif re.fullmatch(r"[a-zA-Z0-9][\w.-]*", line, re.ASCII):
                    bare.append(line)
                else:
                    ignored += 1
            for name in bare:
                choices = constraints.get(name.lower(), set())
                if len(choices) == 1:
                    pins.append(name + "==" + next(iter(choices)))
                else:
                    ignored += 1
            pins = list(dict.fromkeys(pins))
            if ignored or not pins:
                errors.append(
                    f"{rel}: {len(pins)} exact pins, {ignored} unsupported or unresolved lines"
                )
            if not pins:
                continue
            with tempfile.TemporaryDirectory(
                dir=scan_workspace.get(),
            ) as tmp:
                clean = Path(tmp) / "pins.txt"
                clean.write_text("\n".join(pins), encoding="utf8")
                cmd = [
                    exe,
                    "-r",
                    str(clean),
                    "--format",
                    "json",
                    "--no-deps",
                    "--disable-pip",
                    "--progress-spinner",
                    "off",
                ]
                pol = sandbox_policy.set(([Path(tmp)], [], True))
                try:
                    outcome = run_safe_subprocess(
                        cmd, cwd=tmp, timeout=per_file_timeout
                    )
                finally:
                    sandbox_policy.reset(pol)
            if outcome.timed_out:
                timed_out = True
                errors.append(f"{rel}: timed out")
                continue
            if outcome.error:
                errors.append(f"{rel}: subprocess failed")
                continue
            if outcome.stdout.strip() and outcome.returncode in (0, 1):
                try:
                    data = json.loads(outcome.stdout)
                    rows = data.get("dependencies") if isinstance(data, dict) else data
                    if not isinstance(rows, list) or not rows:
                        raise ValueError("missing dependency results")

                    def coordinate(value):
                        return re.sub("[-_.]+", "-", value.lower())

                    actual = {
                        (coordinate(r["name"]), r["version"])
                        for r in rows
                        if isinstance(r, dict)
                        and r.get("name")
                        and r.get("version")
                        and not r.get("skip_reason")
                        and isinstance(r.get("vulns"), list)
                    }
                    expected = {
                        (coordinate(n), v) for n, v in (pin.split("==") for pin in pins)
                    }
                    if actual != expected or len(rows) != len(pins):
                        errors.append(f"{rel}: skipped dependencies")
                    all_findings.extend(parse_pip_audit_json(data, rel))
                    completed += 1
                except (ValueError, TypeError, AttributeError, KeyError):
                    errors.append(f"{rel}: invalid audit response")
            else:
                errors.append(f"{rel}: registry lookup failed")

        duration = time.perf_counter() - t0
        if timed_out and not completed:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="timeout",
                version=version,
                duration_seconds=duration,
                message="; ".join(errors),
            )

        if errors and not completed:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="failed",
                version=version,
                duration_seconds=duration,
                message=f"pip-audit could not complete lookup (offline or unpinned deps): {'; '.join(errors)[:260]}",
            )

        msg = f"Audited {completed} requirements file(s) ({len(all_findings)} vulnerabilities)."
        if errors:
            msg += f" Partial warnings: {'; '.join(errors)[:160]}"
        return AnalyzerResult(
            name=self.name,
            display_name=self.display_name,
            target_languages=self.target_languages,
            status="partial" if errors else "completed",
            findings=all_findings,
            version=version,
            duration_seconds=duration,
            message=msg,
        )

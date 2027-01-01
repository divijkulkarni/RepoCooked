"""npm audit Node.js dependency adapter (uses --package-lock-only --ignore-scripts)."""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, ClassVar

from app.core.limits import sandbox_policy, scan_workspace, tool_scope
from app.core.security import run_safe_subprocess
from app.engines.analyzers.base import AnalyzerAdapter, AnalyzerResult
from app.engines.normalizer import NormalizedFinding, normalize_relative_path


def parse_npm_audit_json(
    raw_json: str | dict, lockfile_rel_path: str
) -> list[NormalizedFinding]:
    """Parse npm audit JSON (v7+ vulnerabilities schema & legacy advisories schema)."""
    data = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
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

            summary = (
                "; ".join(advisory_titles[:3]) or f"Vulnerable dependency range {rng}"
            )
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

    def get_version(self):
        # Read only the metadata adjacent to the installed Windows npm shim.
        exe = self.executable()
        if exe and os.name == "nt":
            try:
                shim = Path(exe).resolve()
                folder = shim.parent
                package = folder / "node_modules/npm/package.json"
                if folder.name == ".bin" and folder.parent.name == "node_modules":
                    # npm-installed Windows toolchain. Never search the repository or ancestors.
                    with shim.open("rb") as stream:
                        command = stream.read(8193)
                    cli = folder.parent / "npm/bin/npm-cli.js"
                    if (
                        len(command) <= 8192
                        and rb"%dp0%\..\npm\bin\npm-cli.js" in command
                        and cli.is_file()
                    ):
                        package = folder.parent / "npm/package.json"
                with package.open("rb") as stream:
                    meta = json.loads(stream.read(65536))
                if (
                    isinstance(meta, dict)
                    and meta.get("name") == "npm"
                    and re.fullmatch(r"\d+\.\d+\.\d+", str(meta.get("version", "")))
                ):
                    return meta["version"]
            except (OSError, ValueError, RecursionError):
                pass
        return super().get_version()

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
        ]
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
        version_ms = round((time.perf_counter() - t0) * 1000, 2)
        all_findings: list[NormalizedFinding] = []
        errors: list[str] = []

        if len(lockfiles) > 3:
            errors.append("Lockfile limit reached (3)")
            lockfiles = lockfiles[:3]
        completed = 0
        deadline = t0 + timeout
        attempts = 0
        for index, lockfile in enumerate(lockfiles):
            scope = tool_scope.get()
            if scope and scope[1].is_set():
                errors.append("cancelled")
                break
            budget = (deadline - time.perf_counter()) / (len(lockfiles) - index)
            if budget <= 0:
                errors.append("audit deadline reached")
                break
            end = time.perf_counter() + budget
            rel = normalize_relative_path(str(lockfile), str(repo_path))
            cmd = [exe, "audit", "--json", "--package-lock-only", "--ignore-scripts"]
            # Keep repository npmrc, hooks and parent workspaces out of the lookup.
            with tempfile.TemporaryDirectory(
                dir=scan_workspace.get(),
            ) as tmp:
                shutil.copyfile(lockfile, Path(tmp) / "package-lock.json")
                manifest = lockfile.with_name("package.json")
                if manifest.is_file():
                    shutil.copyfile(manifest, Path(tmp) / "package.json")
                cmd.extend(
                    ["--registry=https://registry.npmjs.org/", "--workspaces=false"]
                )
                # Keep npm network retries inside the per-lockfile deadline.
                cmd.extend(
                    [
                        "--fetch-retries=0",
                        "--fetch-timeout=" + str(max(1, min(20000, int(budget * 450)))),
                        "--update-notifier=false",
                        "--no-fund",
                    ]
                )
                detail = ""
                for attempt in range(2):
                    attempts += 1
                    pol = sandbox_policy.set(([Path(tmp)], [], True))
                    try:
                        outcome = run_safe_subprocess(
                            cmd,
                            cwd=tmp,
                            timeout=max(0.01, end - time.perf_counter()),
                        )
                    finally:
                        sandbox_policy.reset(pol)
                    match = re.search(
                        r"\b(ETIMEDOUT|ECONNRESET|EAI_AGAIN|ENOTFOUND|ECONNREFUSED|E429|E50[234])\b",
                        (outcome.stderr or "")[:2048] + (outcome.stdout or "")[:1024],
                    )
                    detail = match[1] if match else ""
                    transient = detail in {
                        "ETIMEDOUT",
                        "ECONNRESET",
                        "EAI_AGAIN",
                        "E502",
                        "E503",
                        "E504",
                    }
                    if detail == "E429":
                        detail = "registry rate limited (HTTP 429)"
                    if (
                        attempt
                        or outcome.timed_out
                        or not transient
                        or outcome.returncode == 0
                        or end - time.perf_counter() < 2
                        or (scope and scope[1].is_set())
                    ):
                        break
            if outcome.timed_out:
                errors.append(f"{rel}: timed out")
                continue
            if outcome.error:
                errors.append(f"{rel}: subprocess failed")
                continue
            if outcome.stdout.strip():
                try:
                    parsed = json.loads(outcome.stdout)
                    if isinstance(parsed, dict) and parsed.get("error"):
                        err_summary = detail or "registry error"
                        errors.append(f"{rel}: {err_summary[:140]}")
                    elif (
                        outcome.returncode not in (0, 1)
                        or not isinstance(parsed, dict)
                        or not isinstance(parsed.get("vulnerabilities"), dict)
                        or any(
                            not isinstance(v, dict)
                            for v in parsed["vulnerabilities"].values()
                        )
                    ):
                        errors.append(f"{rel}: unsupported audit response")
                    else:
                        all_findings.extend(parse_npm_audit_json(parsed, rel))
                        completed += 1
                except (
                    json.JSONDecodeError,
                    ValueError,
                    TypeError,
                    AttributeError,
                    KeyError,
                    RecursionError,
                ):
                    errors.append(f"{rel}: invalid audit response")
            else:
                errors.append(f"{rel}: {detail or 'no JSON response from npm'}")

        duration = time.perf_counter() - t0
        timing = {
            "version_ms": version_ms,
            "attempts": attempts,
            "completed_locks": completed,
            "audit_ms": round(duration * 1000 - version_ms, 2),
        }
        if errors and not completed:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="failed",
                version=version,
                duration_seconds=duration,
                diagnostics=timing,
                message=f"npm audit could not complete: {'; '.join(errors)[:260]}",
            )

        msg = f"Audited {completed} lockfile(s) ({len(all_findings)} vulnerabilities, {attempts} attempts)."
        if errors:
            msg += f" Warnings: {'; '.join(errors)[:160]}"
        return AnalyzerResult(
            name=self.name,
            display_name=self.display_name,
            target_languages=self.target_languages,
            status="partial" if errors else "completed",
            findings=all_findings,
            version=version,
            duration_seconds=duration,
            diagnostics=timing,
            message=msg,
        )

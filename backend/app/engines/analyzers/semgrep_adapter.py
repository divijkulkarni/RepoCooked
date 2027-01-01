"""Semgrep multi-language static security analysis adapter."""

from __future__ import annotations

import base64
import csv
import hashlib
import json
import re
import sys
import time
from pathlib import Path
from typing import Any

from app.core.config import get_settings
from app.core.display import rule_name
from app.core.security import run_safe_subprocess
from app.engines.analyzers.base import AnalyzerAdapter, AnalyzerResult
from app.engines.normalizer import NormalizedFinding, normalize_relative_path

from .diagnostics import interpret

BUNDLED_RULES_PATH = (
    Path(__file__).resolve().parents[1] / "rules" / "codeguard-multi.yml"
)

SUPPORTED_SEMGREP_LANGUAGES = {
    "Python",
    "JavaScript",
    "TypeScript",
    "Java",
    "Go",
    "PHP",
    "C",
    "C++",
}


def _extract_cwe(metadata: dict[str, Any]) -> str | None:
    cwe = metadata.get("cwe")
    if isinstance(cwe, list) and cwe:
        raw = str(cwe[0])
    elif isinstance(cwe, str):
        raw = cwe
    else:
        return None
    if ":" in raw:
        return raw.split(":", 1)[0].strip()
    return raw.strip() or None


def _extract_owasp(metadata: dict[str, Any]) -> str | None:
    owasp = metadata.get("owasp")
    if isinstance(owasp, list) and owasp:
        return str(owasp[0])[:120]
    if isinstance(owasp, str):
        return owasp[:120]
    return None


def parse_semgrep_json(
    raw_json: str | dict, repo_root: Path
) -> list[NormalizedFinding]:
    """Parse Semgrep JSON output into canonical NormalizedFinding records."""
    data = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
    results = data.get("results", []) or []
    findings: list[NormalizedFinding] = []
    root_str = str(repo_root)

    for item in results:
        extra = item.get("extra") or {}
        metadata = extra.get("metadata") or {}
        rule_id = rule_name(item.get("check_id"))
        file_path = normalize_relative_path(str(item.get("path") or ""), root_str)
        start_line = int((item.get("start") or {}).get("line") or 1)
        end_line = int((item.get("end") or {}).get("line") or start_line)
        message = str(extra.get("message") or rule_id).strip()
        lines_evidence = str(extra.get("lines") or "").strip()
        if lines_evidence.lower() == "requires login":
            lines_evidence = ""

        # Semgrep severities: ERROR, WARNING, INFO (metadata.severity may also specify HIGH/MEDIUM/LOW)
        sev = str(metadata.get("severity") or extra.get("severity") or "WARNING")
        conf = str(metadata.get("confidence") or "MEDIUM")
        cwe_id = _extract_cwe(metadata)
        owasp = _extract_owasp(metadata)
        category_meta = str(metadata.get("category") or "security").lower()
        raw_id = str(item.get("check_id")).lower()
        is_secret = "secret" in raw_id or "credential" in raw_id or cwe_id == "CWE-798"

        fix_hint = str(extra.get("fix") or "").strip()
        remediation = str(metadata.get("remediation") or "").strip()
        if not remediation and fix_hint:
            remediation = f"Apply Semgrep suggested pattern:\n{fix_hint[:500]}"
        elif not remediation:
            remediation = f"Review the flagged pattern ({rule_id}) and apply input validation, encoding, or safe API alternatives."

        title_part = (
            rule_id.rsplit(".", 1)[-1]
            .replace("-", " ")
            .replace("_", " ")
            .strip()
            .title()
        )
        title = title_part[:120] if title_part else "Semgrep Security Finding"

        finding = NormalizedFinding(
            rule_id=rule_id,
            title=title,
            description=message,
            file_path=file_path,
            start_line=start_line,
            end_line=end_line,
            severity=sev,
            confidence=conf,
            analyzer="semgrep",
            evidence=lines_evidence or message[:300],
            cwe_id=cwe_id,
            owasp_category=owasp,
            remediation=remediation,
            category="secret"
            if is_secret
            else ("quality" if category_meta == "best-practice" else "security"),
            is_secret=is_secret,
            code_snippet=lines_evidence,
        ).finalize()
        findings.append(finding)

    return findings


def _windows_tool_version(executable: Path) -> str | None:
    """Read a separate venv's version only for its recorded Windows launcher."""
    from importlib import metadata

    try:
        exe = executable.resolve()
        env = exe.parent.parent
        if (
            exe.name.lower() != "semgrep.exe"
            or exe.parent.name.lower() != "scripts"
            or not (env / "pyvenv.cfg").is_file()
            or not 0 < exe.stat().st_size <= 1024 * 1024
        ):
            return None
        packages = env / "Lib" / "site-packages"
        matches = list(metadata.distributions(name="semgrep", path=[str(packages)]))
        if len(matches) != 1:
            return None
        dist = matches[0]
        version = dist.version
        if not version or not re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", version):
            return None
        digest = base64.urlsafe_b64encode(hashlib.sha256(exe.read_bytes()).digest())
        for entry in dist.files or ():
            if (
                str(entry) == "../../Scripts/semgrep.exe"
                and entry.hash
                and entry.hash.mode == "sha256"
                and entry.hash.value == digest.decode("ascii").rstrip("=")
            ):
                return version
    except (OSError, ValueError, csv.Error, TypeError, IndexError):
        return None
    return None


class SemgrepAdapter(AnalyzerAdapter):
    """Primary multi-language static security analysis adapter using Semgrep CLI."""

    name = "semgrep"
    display_name = "Semgrep"
    binary_name = "semgrep"
    target_languages = sorted(SUPPORTED_SEMGREP_LANGUAGES)

    def get_version(self):
        # A matching venv entry point can report its installed distribution
        # without booting the CLI and its rule loader twice per scan.
        import sysconfig
        from importlib import metadata

        exe = self.executable()
        if (
            exe
            and Path(exe).resolve().parent
            == Path(sysconfig.get_path("scripts")).resolve()
        ):
            try:
                return metadata.version("semgrep")
            except metadata.PackageNotFoundError:
                pass
        if exe and (version := _windows_tool_version(Path(exe))):
            return version
        return super().get_version()

    def run(
        self,
        repo_path: Path,
        detected_languages: dict[str, Any],
        timeout: int = 120,
    ) -> AnalyzerResult:
        lang_names = set((detected_languages or {}).get("by_language", {}).keys())
        if "by_language" in detected_languages and not (
            lang_names & SUPPORTED_SEMGREP_LANGUAGES
        ):
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="not_applicable",
                message="No Semgrep-targeted languages detected in repository.",
            )

        exe = self.executable()
        if not exe:
            return AnalyzerResult(
                name=self.name,
                display_name=self.display_name,
                target_languages=self.target_languages,
                status="unavailable",
                message=(
                    "Semgrep CLI is not installed on this host. "
                    "Check your installation with python launch.py --doctor from the project folder."
                ),
            )

        cfg = get_settings()
        cmd = [
            exe,
            "scan",
            "--json",
            "--quiet",
            "--no-git-ignore",
            "--metrics=off",
            "--disable-version-check",
            "--jobs",
            "1",
        ]
        if BUNDLED_RULES_PATH.is_file():
            cmd.extend(["--config", str(BUNDLED_RULES_PATH)])
        if cfg.semgrep_config.strip():
            cmd.extend(["--config", cfg.semgrep_config.strip()])
        t0 = time.perf_counter()
        version = self.get_version()
        # Windows RPC target discovery can walk the surrounding development
        # checkout. Pin it to the job tree on versions with the tested flag.
        if sys.platform == "win32":
            release = re.match(r"^1\.(\d+)\.", version or "")
            if release and int(release[1]) >= 190:
                cmd.extend(["--project-root", str(repo_path.resolve())])
        cmd.append(str(repo_path))
        outcome = run_safe_subprocess(
            cmd,
            cwd=repo_path,
            timeout=timeout,
            read_only_dirs=[repo_path, BUNDLED_RULES_PATH.parent],
            allow_network=False,
        )
        duration = time.perf_counter() - t0

        return interpret(
            self, repo_path, outcome, version, duration, parse_semgrep_json
        )

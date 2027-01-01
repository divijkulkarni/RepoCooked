"""Bandit Python security analyzer adapter."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, ClassVar

from app.core.security import run_safe_subprocess
from app.engines.analyzers.base import AnalyzerAdapter, AnalyzerResult
from app.engines.normalizer import NormalizedFinding, normalize_relative_path

from .diagnostics import interpret

_BANDIT_REMEDIATIONS: dict[str, str] = {
    "B102": "Avoid exec(). Use explicit dispatch tables or safe parsing instead.",
    "B105": "Remove hardcoded secrets and load credentials from environment variables or a secrets manager.",
    "B106": "Avoid hardcoded password arguments; inject credentials securely at runtime.",
    "B107": "Do not default password parameters to literal strings.",
    "B108": "Use tempfile.mkstemp() or tempfile.TemporaryDirectory() instead of predictable /tmp paths.",
    "B301": "Avoid pickle for untrusted data; use JSON or a strictly typed schema serializer.",
    "B303": "Replace MD5/SHA1 with SHA-256 or stronger (use Argon2/bcrypt for password hashing).",
    "B307": "Replace eval() with ast.literal_eval() or an explicit safe parser.",
    "B324": "Use SHA-256/SHA-384/SHA-512 instead of weak hash algorithms.",
    "B501": "Enable TLS certificate verification (verify=True) and fix CA bundle configuration.",
    "B506": "Replace yaml.load() with yaml.safe_load() to prevent arbitrary object instantiation.",
    "B602": "Avoid subprocess with shell=True. Pass an argument list and validate user input strictly.",
    "B605": "Avoid os.system() / shell command construction; use subprocess.run([...], shell=False).",
    "B608": "Use parameterized SQL queries (bind variables) instead of string formatting or concatenation.",
}


def parse_bandit_json(raw_json: str | dict, repo_root: Path) -> list[NormalizedFinding]:
    """Parse Bandit JSON report into canonical NormalizedFinding records."""
    data = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
    results = data.get("results", []) or []
    findings: list[NormalizedFinding] = []
    root_str = str(repo_root)

    for item in results:
        test_id = str(item.get("test_id") or "B000")
        test_name = str(item.get("test_name") or test_id)
        issue_text = str(item.get("issue_text") or "").strip()
        sev = str(item.get("issue_severity") or "MEDIUM")
        conf = str(item.get("issue_confidence") or "MEDIUM")
        file_path = normalize_relative_path(str(item.get("filename") or ""), root_str)
        start_line = int(item.get("line_number") or 1)
        line_range = item.get("line_range") or [start_line]
        end_line = (
            int(max(line_range))
            if isinstance(line_range, list) and line_range
            else start_line
        )
        code = str(item.get("code") or "").strip()

        cwe_obj = item.get("issue_cwe") or {}
        cwe_id = (
            f"CWE-{cwe_obj['id']}"
            if isinstance(cwe_obj, dict) and cwe_obj.get("id")
            else None
        )
        is_secret = test_id in {"B105", "B106", "B107"} or cwe_id == "CWE-798"

        remediation = _BANDIT_REMEDIATIONS.get(
            test_id,
            f"Remediate Bandit rule {test_id} ({test_name}) by replacing the insecure construct with a safe standard-library alternative.",
        )

        title = test_name.replace("_", " ").strip().title()
        finding = NormalizedFinding(
            rule_id=f"bandit.{test_id}",
            title=f"{test_id}: {title}"[:180],
            description=issue_text,
            file_path=file_path,
            start_line=start_line,
            end_line=end_line,
            severity=sev,
            confidence=conf,
            analyzer="bandit",
            evidence=code[:1200]
            if not is_secret
            else f"Hardcoded secret pattern flagged by Bandit rule {test_id} (value redacted).",
            cwe_id=cwe_id,
            remediation=remediation,
            category="secret" if is_secret else "security",
            is_secret=is_secret,
            code_snippet="" if is_secret else code,
        ).finalize()
        findings.append(finding)

    return findings


class BanditAdapter(AnalyzerAdapter):
    """Security analysis adapter for Python codebases using Bandit."""

    name = "bandit"
    display_name = "Bandit"
    binary_name = "bandit"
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
                message="Bandit CLI is not installed on this host.",
            )

        cmd = [
            exe,
            "-r",
            str(repo_path),
            "-f",
            "json",
            "-q",
            "--exit-zero",
            "-x",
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

        return interpret(self, repo_path, outcome, version, duration, parse_bandit_json)

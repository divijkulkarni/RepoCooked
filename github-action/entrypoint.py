"""Reusable GitHub Action entrypoint for CodeGuard AI PR security scanning.

Reuses the real backend analyzer adapters, normalizer, heuristic risk scorer,
and deduplication engine. Publishes a Markdown summary to $GITHUB_STEP_SUMMARY,
writes a structured redacted JSON report, and optionally fails on severity threshold.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ACTION_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ACTION_DIR.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.security import redact_secrets  # noqa: E402
from app.engines.analyzers import get_all_adapters  # noqa: E402
from app.engines.ingestion import BINARY_EXTENSIONS, EXCLUDED_DIRS  # noqa: E402
from app.engines.risk_scorer import compute_overall_scan_risk  # noqa: E402
from app.intelligence.language_detector import detect_languages  # noqa: E402
from app.ml.clustering import deduplicate_findings  # noqa: E402

_SEV_ORDER = {"none": 99, "critical": 4, "high": 3, "medium": 2, "low": 1}


def _collect_repo_files(root: Path) -> list[str]:
    files: list[str] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(root)
        if any(part in EXCLUDED_DIRS for part in rel.parts):
            continue
        if p.suffix.lower() in BINARY_EXTENSIONS:
            continue
        files.append(rel.as_posix())
    return files


def _bool_env(name: str, default: bool = True) -> bool:
    raw = os.environ.get(name, str(default)).strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _write_github_output(key: str, value: str) -> None:
    out_file = os.environ.get("GITHUB_OUTPUT")
    if out_file:
        with open(out_file, "a", encoding="utf-8") as handle:
            handle.write(f"{key}={value}\n")


def _write_step_summary(markdown: str) -> None:
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as handle:
            handle.write(markdown + "\n")
    else:
        print(markdown)


def _escape_md_cell(text: str) -> str:
    return redact_secrets(text or "").replace("|", "\\|").replace("\n", " ").replace("\r", "")[:140]


def main() -> int:
    target = Path(os.environ.get("CG_TARGET_PATH", ".")).resolve()
    fail_on = os.environ.get("CG_FAIL_ON_SEVERITY", "high").strip().lower()
    if fail_on not in _SEV_ORDER:
        fail_on = "high"
    report_path = Path(os.environ.get("CG_REPORT_PATH", "codeguard-report.json"))

    if not target.is_dir():
        print(f"CodeGuard AI error: target path '{target}' does not exist.", file=sys.stderr)
        return 1

    enabled_map = {
        "semgrep": _bool_env("CG_ENABLE_SEMGREP", True),
        "bandit": _bool_env("CG_ENABLE_BANDIT", True),
        "ruff": _bool_env("CG_ENABLE_RUFF", True),
        "gitleaks": _bool_env("CG_ENABLE_GITLEAKS", True),
        "pip-audit": _bool_env("CG_ENABLE_PIP_AUDIT", True),
        "npm-audit": _bool_env("CG_ENABLE_NPM_AUDIT", True),
    }

    rel_paths = _collect_repo_files(target)
    languages = detect_languages(target, rel_paths)

    raw_findings = []
    statuses = []
    for adapter in get_all_adapters():
        if not enabled_map.get(adapter.name, True):
            statuses.append(
                {
                    "name": adapter.name,
                    "display_name": adapter.display_name,
                    "status": "skipped",
                    "findings_count": 0,
                    "message": "Disabled by action input.",
                }
            )
            continue
        res = adapter.run(target, languages, timeout=120)
        raw_findings.extend(res.findings)
        statuses.append(res.to_status_dict())

    findings, removed_dups = deduplicate_findings(raw_findings)
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
    overall_score, overall_sev = compute_overall_scan_risk([f.risk_score for f in findings])

    report = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "CodeGuard AI GitHub Action",
        "disclaimer": (
            "Static analysis cannot guarantee 100% detection. Risk scores use the explainable "
            "heuristic formula 0.4*S + 0.3*C + 0.2*E + 0.1*X (not an ML prediction). Secrets are redacted."
        ),
        "languages": languages,
        "overall_risk_score_heuristic": overall_score,
        "overall_severity": overall_sev,
        "total_findings": len(findings),
        "duplicates_removed": removed_dups,
        "severity_counts": sev_counts,
        "analyzer_statuses": statuses,
        "findings": [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity,
                "confidence": f.confidence,
                "analyzer": f.analyzer,
                "file_path": f.file_path,
                "start_line": f.start_line,
                "end_line": f.end_line,
                "cwe_id": f.cwe_id,
                "is_secret": f.is_secret,
                "evidence": redact_secrets(f.evidence),
                "risk_score_heuristic": f.risk_score,
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Build GitHub Actions job summary (no raw secrets ever emitted)
    lines = [
        "## CodeGuard AI — Security Audit Summary",
        "",
        f"**Overall Heuristic Risk:** `{overall_score:.2f}` (`{overall_sev.upper()}`) &middot; "
        f"**Unique Findings:** `{len(findings)}` (Critical: {sev_counts['critical']}, "
        f"High: {sev_counts['high']}, Medium: {sev_counts['medium']}, Low: {sev_counts['low']})",
        "",
        f"**Detected Primary Language:** `{languages.get('primary_language', 'Unknown')}` &middot; "
        f"**Files Inspected:** `{len(rel_paths)}` &middot; **Threshold:** `{fail_on.upper()}`",
        "",
        "### Analyzer Execution Status",
        "| Analyzer | Status | Findings | Notes |",
        "| --- | --- | ---: | --- |",
    ]
    for st in statuses:
        lines.append(
            f"| {st['display_name']} | `{st['status']}` | {st['findings_count']} | {_escape_md_cell(st.get('message', ''))} |"
        )

    lines.extend(["", "### Top Findings (max 20 shown)"])
    if not findings:
        lines.append("_No findings reported by the executed analyzers._")
    else:
        lines.extend(
            [
                "| Severity | Risk | Analyzer | Rule | Location | Title |",
                "| --- | ---: | --- | --- | --- | --- |",
            ]
        )
        for f in findings[:20]:
            lines.append(
                f"| `{f.severity.upper()}` | `{f.risk_score:.2f}` | `{f.analyzer}` | "
                f"`{_escape_md_cell(f.rule_id)}` | `{_escape_md_cell(f.file_path)}:{f.start_line}` | "
                f"{_escape_md_cell(f.title)} |"
            )

    lines.extend(
        [
            "",
            "> **Note:** Risk scores are heuristic (`0.4*S + 0.3*C + 0.2*E + 0.1*X`), not ML predictions. "
            "Detected secret values are redacted immediately. Static analysis does not guarantee 100% coverage.",
        ]
    )
    _write_step_summary("\n".join(lines))

    _write_github_output("total-findings", str(len(findings)))
    _write_github_output("overall-severity", overall_sev)
    _write_github_output("overall-risk-score", f"{overall_score:.4f}")

    threshold = _SEV_ORDER[fail_on]
    if fail_on != "none":
        violating = [f for f in findings if _SEV_ORDER.get(f.severity, 0) >= threshold]
        if violating:
            print(
                f"CodeGuard AI gate FAILED: {len(violating)} finding(s) meet or exceed severity '{fail_on}'.",
                file=sys.stderr,
            )
            return 1

    print(f"CodeGuard AI scan passed threshold '{fail_on}' ({len(findings)} findings).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

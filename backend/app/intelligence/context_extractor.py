"""Links normalized findings to source snippets, enclosing symbols, imports, and call sites."""

from __future__ import annotations

from pathlib import Path

from app.core.security import redact_secrets, safe_resolve_child
from app.engines.normalizer import NormalizedFinding
from app.intelligence.ast_parser import FileIntelligence


def enrich_findings_with_context(
    findings: list[NormalizedFinding],
    repo_root: Path,
    file_intel: dict[str, FileIntelligence],
    max_snippet_lines: int = 20,
) -> None:
    """Attach safe, secret-redacted source context to each finding in-place."""
    # Pre-index all call sites by short function name for quick best-effort lookup
    call_sites_by_name: dict[str, list[str]] = {}
    for rel, intel in file_intel.items():
        for call in intel.calls:
            short = call["name"].rsplit(".", 1)[-1]
            call_sites_by_name.setdefault(short, []).append(f"{rel}:{call['line']}")

    for finding in findings:
        context: dict = {
            "enclosing_function": None,
            "enclosing_class": None,
            "imports": [],
            "related_call_sites": [],
            "snippet_redacted": finding.is_secret,
        }

        intel = file_intel.get(finding.file_path)
        if intel is not None:
            context["imports"] = intel.imports[:15]
            for fn in intel.functions:
                if fn.start_line <= finding.start_line <= fn.end_line:
                    context["enclosing_function"] = {
                        "name": fn.name,
                        "start_line": fn.start_line,
                        "end_line": fn.end_line,
                    }
                    if fn.name in call_sites_by_name:
                        context["related_call_sites"] = call_sites_by_name[fn.name][:8]
                    break
            for cls in intel.classes:
                if cls.start_line <= finding.start_line <= cls.end_line:
                    context["enclosing_class"] = {
                        "name": cls.name,
                        "start_line": cls.start_line,
                        "end_line": cls.end_line,
                    }
                    break

        # Never attach raw source lines for detected secrets!
        if finding.is_secret:
            finding.code_snippet = (
                f"[Source lines redacted for secret-class finding at {finding.file_path}:{finding.start_line}. "
                "Inspect locally and rotate the exposed credential immediately.]"
            )
            finding.context_info = context
            continue

        # Read surrounding code window safely
        try:
            abs_file = safe_resolve_child(repo_root, finding.file_path)
            if abs_file.is_file():
                all_lines = abs_file.read_text(encoding="utf-8", errors="replace").splitlines()
                half = max(3, max_snippet_lines // 2)
                start_idx = max(0, finding.start_line - 1 - half)
                end_idx = min(len(all_lines), finding.end_line + half)
                numbered = [
                    f"{idx + 1:4d} | {all_lines[idx]}"
                    for idx in range(start_idx, end_idx)
                ]
                finding.code_snippet = redact_secrets("\n".join(numbered))[:4000]
        except Exception:
            # Keep analyzer-supplied snippet (already redacted) if file read fails
            pass

        finding.context_info = context

"""Programming language detection by file extension and manifest names."""

from __future__ import annotations

from pathlib import Path
from typing import Any

EXTENSION_MAP: dict[str, tuple[str, bool]] = {
    # Target languages (analyzed or targeted by analyzers)
    ".rb": ("Ruby", True),
    ".rs": ("Rust", True),
    ".py": ("Python", True),
    ".pyw": ("Python", True),
    ".js": ("JavaScript", True),
    ".mjs": ("JavaScript", True),
    ".cjs": ("JavaScript", True),
    ".jsx": ("JavaScript", True),
    ".ts": ("TypeScript", True),
    ".mts": ("TypeScript", True),
    ".cts": ("TypeScript", True),
    ".tsx": ("TypeScript", True),
    ".java": ("Java", True),
    ".go": ("Go", True),
    ".php": ("PHP", True),
    ".phtml": ("PHP", True),
    ".c": ("C", True),
    ".h": ("C", True),
    ".cc": ("C++", True),
    ".cpp": ("C++", True),
    ".cxx": ("C++", True),
    ".hpp": ("C++", True),
    ".hxx": ("C++", True),
    # Non-primary / config / markup (reported separately for honesty)
    ".html": ("HTML", False),
    ".htm": ("HTML", False),
    ".css": ("CSS", False),
    ".scss": ("CSS", False),
    ".json": ("JSON", False),
    ".yml": ("YAML", False),
    ".yaml": ("YAML", False),
    ".toml": ("TOML", False),
    ".xml": ("XML", False),
    ".sql": ("SQL", False),
    ".sh": ("Shell", False),
    ".md": ("Markdown", False),
    ".txt": ("Text", False),
}

FILENAME_MAP: dict[str, tuple[str, bool]] = {
    "dockerfile": ("Dockerfile", False),
    "makefile": ("Makefile", False),
}

TARGET_LANGUAGES: frozenset[str] = frozenset(
    {"Python", "JavaScript", "TypeScript", "Java", "Go", "PHP", "C", "C++"}
)


def detect_languages(
    repo_root: Path, rel_paths: list[str], measurements=None
) -> dict[str, Any]:
    """Analyze repository files to produce accurate language distribution counts and bytes."""
    by_language: dict[str, dict[str, Any]] = {}
    total_code_bytes = 0
    total_code_files = 0

    for rel in rel_paths:
        p = Path(rel)
        ext = p.suffix.lower()
        name_lower = p.name.lower()

        if ext in EXTENSION_MAP:
            lang, is_code = EXTENSION_MAP[ext]
        elif name_lower in FILENAME_MAP:
            lang, is_code = FILENAME_MAP[name_lower]
        else:
            continue

        abs_path = repo_root / rel
        try:
            if measurements is not None and rel in measurements:
                size, loc = measurements[rel]
            else:
                size = abs_path.stat().st_size
                text = (
                    abs_path.read_text(encoding="utf-8", errors="ignore")
                    if is_code
                    else ""
                )
                loc = (
                    sum(1 for line in text.splitlines() if line.strip())
                    if is_code
                    else 0
                )
                if measurements is not None:
                    measurements[rel] = size, loc
        except OSError:
            size = 0
            loc = 0

        entry = by_language.setdefault(
            lang,
            {
                "language": lang,
                "files": 0,
                "bytes": 0,
                "lines": 0,
                "is_primary_target": lang in TARGET_LANGUAGES,
                "is_code": is_code,
            },
        )
        entry["files"] += 1
        entry["bytes"] += size
        entry["lines"] += loc
        if is_code:
            total_code_bytes += size
            total_code_files += 1

    code_langs = [v for v in by_language.values() if v["is_code"]]
    other_langs = [v for v in by_language.values() if not v["is_code"]]

    for item in code_langs:
        item["percentage"] = (
            round((item["bytes"] / total_code_bytes) * 100, 1)
            if total_code_bytes
            else 0.0
        )
    code_langs.sort(key=lambda x: (-x["bytes"], -x["files"]))
    other_langs.sort(key=lambda x: (-x["files"], x["language"]))

    return {
        "by_language": {item["language"]: item for item in code_langs},
        "distribution": code_langs,
        "other_files": other_langs,
        "primary_language": code_langs[0]["language"] if code_langs else "Unknown",
        "total_code_files": total_code_files,
        "total_code_bytes": total_code_bytes,
    }

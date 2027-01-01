"""Stable public identifiers and scan accounting shared by reports and the API."""

import re
from collections import Counter


def rule_name(raw):
    text = str(raw or "").strip().replace("\\", "/")
    # Local Semgrep configurations may prepend dotted absolute directories.
    bundled = re.search(r"(?:^|[./:])(codeguard\.[\w.-]+)$", text, re.IGNORECASE)
    if bundled:
        return bundled.group(1)
    if (
        "/" in text
        or ":" in text
        or re.match(r"(?i)^(?:users|home|tmp|[a-z]\.users)\.", text)
    ):
        text = text.split("/")[-1].split(".")[-1]
    return text if re.fullmatch(r"[\w.-]{1,160}", text) else "semgrep.unknown"


def coverage(rows):
    counts = Counter(row.get("status") for row in rows)
    applicable = len(rows) - counts["skipped"] - counts["not_applicable"]
    done = counts["completed"]
    return {
        "completed": done,
        "applicable": applicable,
        "reported": len(rows),
        "skipped": counts["skipped"],
        "not_applicable": counts["not_applicable"],
        "state": "partial"
        if counts["partial"]
        else "no results"
        if not done
        else "partial"
        if done < applicable
        else "complete",
    }

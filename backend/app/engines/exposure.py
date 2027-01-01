"""Review context is separate from analyzer severity and raw scan risk."""

import re
from collections import Counter
from pathlib import PurePosixPath

from .risk_scorer import compute_overall_scan_risk

TEST = re.compile(
    r"(^test[_.]|[._](?:test|spec|tests)\.|_test\.|Test\.java$)", re.IGNORECASE
)
PLACEHOLDER = re.compile(
    r"""(?i)\b(?:password|secret|api[_-]?key|token)\s*["']?\s*[:=]\s*["'](?:changeme|replace.me|example|dummy|placeholder|your[_-](?:token|key|password))["']\s*[,;]?\s*$"""
)


def context(path, origin="", prefix="", source_url=""):
    if source_url in {"sample://vuln-python-app", "sample://vuln-node-app"}:
        return "intentional fixture", "built-in training sample identifier", 0.3
    p = PurePosixPath(path.lower())
    dirs = set(p.parts[:-1])
    if (
        p.name.startswith("dockerfile")
        or ".github" in dirs
        or p.suffix in {".tf", ".tfvars"}
        or p.name.startswith(("compose.", "docker-compose"))
    ):
        return "build or deployment", "deployment file or workflow", 1
    if dirs & {
        "sample-repositories",
        "fixtures",
        "testdata",
        "examples",
        "demo",
        "samples",
    }:
        fixture = "fixtures" in dirs or "testdata" in dirs
        verified = any(x.startswith(("vuln-", "vulnerable-")) for x in p.parts) or bool(
            re.search(
                r"(?im)^\s*(?:#|//|/\*)\s*(?:intentionally vulnerable|demo only|test fixture)\b",
                prefix,
            )
        )
        return (
            "intentional fixture" if verified else "fixture" if fixture else "example",
            "sample path plus training marker" if verified else "sample path only",
            0.3 if verified else 1,
        )
    if TEST.search(p.name) or dirs & {
        "tests",
        "test",
        "__tests__",
        "spec",
        "integration-tests",
    }:
        confirmed = bool(
            TEST.search(p.name)
            and dirs & {"tests", "test", "__tests__", "spec", "integration-tests"}
        ) or bool(
            re.search(
                r"(?m)^\s*(?:import (?:pytest|unittest)|def test_\w+|(?:it|describe|test)\s*\(|@Test\b)",
                prefix,
            )
        )
        return (
            "test",
            "test path and test marker" if confirmed else "possible test only",
            0.55 if confirmed else 1,
        )
    if p.suffix in {".md", ".rst", ".adoc"} or "docs" in dirs:
        return (
            "documentation",
            "documentation format or path",
            0.4 if p.suffix in {".md", ".rst", ".adoc"} else 1,
        )
    if origin in {"third_party", "minified", "generated"}:
        return origin, "source ownership heuristic, may ship", 1
    return "application or unknown", "no verified non-runtime context", 1


def exposure(items, root, source_url=""):
    scores, counts, groups, cache = [], Counter(), Counter(), {}
    for f in items:
        path = f.file_path
        if path not in cache:
            prefix = ""
            if (
                len(cache) < 2500
                and not path.startswith("/")
                and not any(x in path for x in ("..", ":", chr(92), chr(0)))
            ):
                try:
                    file = root / path
                    if file.resolve().is_relative_to(root):
                        with file.open("rb") as stream:
                            prefix = stream.read(4096).decode("utf8", "replace")
                except (ValueError, OSError):
                    pass
            origin = (f.context_info or {}).get("origin", {}).get("kind", "")
            cache[path] = (
                context(path, origin, prefix, source_url),
                frozenset(
                    i
                    for i, line in enumerate(prefix.splitlines(keepends=True), 1)
                    if line.endswith(("\n", "\r")) and PLACEHOLDER.search(line)
                ),
            )
        (kind, reason, weight), placeholders = cache[path]
        quality = f.category == "quality" and not f.is_secret and not f.cwe_id
        review = "security"
        if f.is_secret:
            weight = 1
            review = (
                "possible placeholder - verify"
                if f.start_line in placeholders
                else "credential review"
            )
            reason += ". Credentials retain full weight"
        elif quality:
            review = "maintainability"
            weight = 0
            reason += ". Non-security lint excluded from exposure"
        value = round(f.risk_score * weight, 4)
        if not quality:
            scores.append(value)
        counts[review] += 1
        groups[(kind, f.analyzer, f.rule_id, f.severity)] += 1
        f.context_info = {
            **(f.context_info or {}),
            "exposure": {
                "context": kind,
                "reason": reason,
                "review": review,
                "weight": weight,
                "score": value,
            },
        }
    score, level = compute_overall_scan_risk(scores)
    return {
        "version": "1",
        "score": score if scores else None,
        "severity": level if scores else None,
        "counts": dict(counts),
        "groups": [
            {"context": k, "analyzer": a, "rule": r, "severity": s, "count": n}
            for (k, a, r, s), n in groups.most_common(30)
            if n > 1
        ],
    }

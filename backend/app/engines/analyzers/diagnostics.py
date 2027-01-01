"""Interpret local analyzer output without persisting raw error text or stderr."""

import json
import re
from pathlib import PurePosixPath

from app.core.security import redact_secrets

from .base import AnalyzerResult


def _relative(value, root):
    if not isinstance(value, str):
        return None
    path = value.replace("\\", "/")
    prefix = root.as_posix().rstrip("/") + "/"
    if path.lower().startswith(prefix.lower()):
        path = path[len(prefix) :]
    p = PurePosixPath(path)
    if p.is_absolute() or ".." in p.parts or ":" in path or not p.name:
        return None
    return str(p)


def _classify(value):
    text = re.sub("[^a-z]", "", str(value).lower())
    for label, words in (
        (
            "configuration error",
            (
                "invalidrule",
                "configerror",
                "invalidconfig",
                "schemavalidation",
                "ruleparse",
            ),
        ),
        (
            "engine failure",
            ("internalerror", "outofmemory", "fatalerror", "segmentationfault"),
        ),
        ("encoding error", ("unicode", "decode", "encoding")),
        (
            "syntax error",
            (
                "syntaxerror",
                "invalidsyntax",
                "parseerror",
                "partialparsing",
                "lexicalerror",
                "parsingerror",
            ),
        ),
        ("file timeout", ("timeout", "timedout")),
        (
            "file access error",
            ("permissiondenied", "nosuchfile", "filenotfound", "accessdenied"),
        ),
        (
            "file processing error",
            ("exceptionwhilescanningfile", "unsupportedlanguage"),
        ),
    ):
        if any(word in text for word in words):
            return label
    return "unclassified error"


def interpret(adapter, root, outcome, version, duration, parse):
    code = outcome.returncode
    info = {"exit_code": code if code != -1 else None, "issues": []}
    findings = []

    def finish(status, reason):
        label = f"Exit {code}. " if code != -1 else ""
        if status != "completed" and outcome.stderr.strip():
            info["stderr_category"] = _classify(outcome.stderr[:4096])
            if info["stderr_category"] != "unclassified error":
                reason += " Stderr category: " + info["stderr_category"] + "."
        return AnalyzerResult(
            name=adapter.name,
            display_name=adapter.display_name,
            target_languages=adapter.target_languages,
            status=status,
            version=version,
            duration_seconds=duration,
            findings=findings,
            diagnostics=info,
            message=label + reason,
        )

    if outcome.timed_out:
        return finish("timeout", "Analyzer exceeded its time limit.")
    if outcome.error:
        return finish("failed", "Analyzer could not start or finish.")
    try:
        data = json.loads(outcome.stdout)
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise TypeError
        findings = parse(data, root)
    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        IndexError,
        OverflowError,
        RecursionError,
    ):
        return finish("failed", "Invalid or truncated analyzer JSON.")
    errors = data.get("errors", [])
    if not isinstance(errors, list):
        return finish("failed", "Invalid analyzer error list.")
    info["error_count"] = len(errors)
    if not errors:
        if code != 0:
            return finish(
                "failed",
                "Unexpected analyzer exit status. Check local installation and configuration.",
            )
        return finish(
            "completed",
            f"{adapter.display_name} finished with {len(findings)} findings.",
        )

    affected = set()
    recoverable = True
    for err in errors:
        item = err if isinstance(err, dict) else {}
        location = item.get("location")
        location = location if isinstance(location, dict) else {}
        path = _relative(
            item.get("filename") or item.get("path") or location.get("path"), root
        )
        start = item.get("start") or location.get("start")
        line = start.get("line") if isinstance(start, dict) else None
        kind = _classify(item.get("type") or item.get("reason") or item.get("message"))
        if path:
            affected.add(path)
        if not path or kind in {
            "configuration error",
            "engine failure",
            "unclassified error",
        }:
            recoverable = False
        if len(info["issues"]) < 6:
            issue = {"category": kind}
            if path:
                issue["file"] = redact_secrets(re.sub(r"[\x00-\x1f\x7f]", "_", path))[
                    :160
                ]
            if type(line) is int and 0 < line < 10000000:
                issue["line"] = line
            info["issues"].append(issue)

    # Bandit starts metrics before parsing. Exclude every file that also reported an error.
    metrics = data.get("metrics")
    paths = data.get("paths")
    scanned = (
        (list(metrics) if isinstance(metrics, dict) else [])
        if adapter.name == "bandit"
        else (paths.get("scanned", []) if isinstance(paths, dict) else [])
    )
    if not isinstance(scanned, list):
        scanned = []
    clean = {_relative(p, root) for p in scanned if p != "_totals"} - affected - {None}
    info["listed_without_errors"] = len(clean)
    partial = code == 0 and recoverable and bool(findings or clean)
    details = []
    for issue in info["issues"][:3]:
        where = issue.get("file", "")
        if "line" in issue:
            where += f":{issue['line']}"
        details.append((issue["category"] + " " + where).strip())
    reason = "Partial coverage" if partial else "Could not confirm reliable coverage"
    return finish(
        "partial" if partial else "failed",
        f"{reason}. {len(errors)} error(s). " + " | ".join(details),
    )

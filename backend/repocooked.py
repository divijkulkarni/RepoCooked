"""Local CLI. Use python -I backend/repocooked.py from a trusted checkout."""

import argparse
import json
import os
import sys
import tempfile
import tomllib
from collections import Counter
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
LEVELS = ("low", "medium", "high", "critical")
TOOLS = {
    "semgrep",
    "ruff",
    "bandit",
    "gitleaks",
    "build-policy",
    "npm-audit",
    "pip-audit",
}


def compare(left, right):
    def counts(doc):
        if doc["schema"] != "repocooked/1" or not doc["complete"]:
            raise ValueError("Cannot compare incomplete reports")
        return Counter(row["identity"] for row in doc["findings"])

    a, b = counts(left), counts(right)
    if left["scope"] != right["scope"]:
        raise ValueError("Different scan policies")
    return {
        "introduced": dict(b - a),
        "recurring": dict(a & b),
        "resolved": dict(a - b),
    }


def policy(args):
    cfg = {}
    if args.config:
        with args.config.open("rb") as f:
            data = f.read(65537)
        if len(data) > 65536:
            raise ValueError("Config too large")
        cfg = tomllib.loads(data.decode())
        if cfg.keys() - {"exclude", "tools", "fail_on"}:
            raise ValueError("Unknown setting")
    tools = args.tool or cfg.get("tools", ["ruff", "bandit", "build-policy"])
    patterns = cfg.get("exclude", [])
    level = args.fail_on or cfg.get("fail_on", "none")
    for items in (tools, patterns):
        if (
            not isinstance(items, list)
            or len(items) > 64
            or not all(isinstance(x, str) and 0 < len(x) <= 250 for x in items)
        ):
            raise ValueError("Invalid list")
    if not tools or set(tools) - TOOLS or level not in (*LEVELS, "none"):
        raise ValueError("Invalid policy")
    return sorted(set(tools)), sorted(set(patterns + args.exclude)), level


def scan(args, tmp):
    root = args.path.resolve(strict=True)
    if (
        not root.is_dir()
        or not root.name
        or root.name.startswith(".")
        or ".." in root.name
    ):
        raise ValueError("Use a named project directory")
    tools, patterns, level = policy(args)
    if args.profile == "quantum":
        if args.tool or level != "none" or args.format == "sbom":
            raise ValueError(
                "Security policy is incompatible with a standalone inventory"
            )
        tools = []
    elif args.profile == "standard" and args.format == "cbom":
        raise ValueError("CBOM requires quantum analysis")
    os.environ.update(
        APP_ENV="local",
        DATABASE_URL="sqlite:///" + Path(tmp, "cli.db").as_posix(),
        SAMPLES_DIR=str(root.parent),
        ALLOW_LOCAL_SAMPLES="true",
        AI_PROVIDER="deterministic",
        LOCK_ADVISORIES="false",
        LOCAL_EXCLUDES=json.dumps(patterns),
        GITHUB_TOKEN="",
        SEMGREP_CONFIG="",
    )
    from app.core.config import get_settings
    from app.core.database import SessionLocal, engine, init_db
    from app.core.security import redact_secrets
    from app.models.entities import Repository, Scan
    from app.quantum.models import Inventory
    from app.quantum.reports import attach, cbom, records
    from app.services.interchange import identity, sarif, sbom
    from app.services.local_jobs import run
    from app.services.scan_service import execute_scan_job

    if Path(get_settings().samples_dir).resolve() != root.parent:
        raise ValueError("Invalid sample root")
    try:
        init_db()
        with SessionLocal.begin() as db:
            job = Scan(
                repository=Repository(
                    name="local",
                    url="sample://local",
                    owner="local",
                    source_type="sample",
                ),
                job_options={
                    "profile": args.profile,
                    "sample_name": root.name,
                    "selected_analyzers": tools,
                    "scan_mode": "full",
                    "enable_ai": False,
                },
            )
            db.add(job)
            db.flush()
            sid = job.id
            if args.profile != "standard":
                db.add(Inventory(scan_id=sid, profile=args.profile))
        run(sid, execute_scan_job)
        with SessionLocal() as db:
            job = db.get(Scan, sid)
            rows = sorted(
                job.findings, key=lambda f: (f.file_path, f.start_line, f.rule_id)
            )
            status = {
                a["name"]: a["status"]
                for a in job.analyzer_statuses or []
                if a["name"] in tools
            }
            gaps = (job.intelligence_summary or {}).get("skipped_reasons", {})
            complete = (
                job.status == "completed"
                and "completed" in status.values()
                and all(status.get(t) in ("completed", "not_applicable") for t in tools)
                and not any(
                    gaps.get(k)
                    for k in (
                        "oversized_file",
                        "max_files_limit",
                        "max_extracted_bytes_limit",
                    )
                )
            )
            inventory = None
            if args.profile != "standard":
                summary = db.get(Inventory, sid).summary
                if not summary or job.status != "completed":
                    raise ValueError("Incomplete analysis")
                inventory = {"summary": summary, "assets": records(db, sid)}
                complete = (
                    (complete or args.profile == "quantum")
                    and not summary["limited"]
                    and not summary["unsupported"]
                    and not summary["skipped"]
                    and summary.get("dependency_coverage") != "partial"
                )
            report = {
                "schema": "repocooked/1",
                "complete": complete,
                "scope": {"tools": tools, "exclude": patterns},
                "analyzers": status,
                "skipped": gaps,
                "files": job.files_scanned,
                "findings": [
                    {
                        "identity": identity(f),
                        "severity": f.severity,
                        "rule": redact_secrets(f.rule_id),
                        "path": redact_secrets(f.file_path),
                        "line": f.start_line,
                        "cwe": f.cwe_id,
                        "title": "Possible exposed credential"
                        if f.is_secret
                        else redact_secrets(f.title),
                    }
                    for f in rows
                ],
            }
            if inventory:
                report["quantum"] = inventory
                report["scope"]["profile"] = args.profile
                if args.profile == "quantum":
                    report = {
                        "schema": "repocooked/quantum-1",
                        "complete": complete,
                        "quantum": inventory,
                    }
            if args.format == "text":
                output = [
                    f"RepoCooked   {job.files_scanned} files   {len(rows)} findings",
                    "  ".join(f"{k}={v}" for k, v in status.items()),
                ]
                if inventory:
                    if args.profile == "quantum":
                        output = []
                    output.append(
                        f"Quantum readiness estimate {summary['score'] if summary['score'] is not None else 'unscored'} | {summary['total']} observations | policy {summary['version']}"
                    )
                    output.extend(
                        f"{r['category']}  {r['path']}:{r['line'] or '-'}  {r['name']}  {r['confidence']}"
                        for r in inventory["assets"]
                    )
                output.extend(
                    f"{r['severity']:8} {r['path']}:{r['line']}  {r['rule']}  {r['title']}"
                    for r in report.get("findings", [])
                )
                result = "\n".join(
                    "".join(c if c.isprintable() else "?" for c in line)
                    for line in output
                )
            else:
                obj = (
                    cbom(summary, inventory["assets"])
                    if args.format == "cbom"
                    else attach(db, job, sarif(job, rows), "sarif")
                    if args.format == "sarif"
                    else sbom(job)
                    if args.format == "sbom"
                    else report
                )
                result = json.dumps(obj, ensure_ascii=True)
            if not complete:
                print(
                    "Incomplete scan. Check tool availability, input limits and analyzer statuses.",
                    file=sys.stderr,
                )
                return result, 2
            return result, int(
                level != "none"
                and any(f.severity in LEVELS[LEVELS.index(level) :] for f in rows)
            )
    finally:
        engine.dispose()


def main():
    parser = argparse.ArgumentParser(prog="repocooked")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("scan")
    p.add_argument("path", type=Path)
    p.add_argument("--config", type=Path)
    p.add_argument("--exclude", action="append", default=[])
    p.add_argument("--tool", action="append", choices=sorted(TOOLS))
    p.add_argument(
        "--profile",
        choices=("standard", "quantum", "comprehensive"),
        default="standard",
    )
    p.add_argument(
        "--format", choices=("text", "json", "sarif", "sbom", "cbom"), default="text"
    )
    p.add_argument("--fail-on", choices=(*LEVELS, "none"))
    c = sub.add_parser("compare")
    c.add_argument("before", type=Path)
    c.add_argument("after", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "compare":
            print(
                json.dumps(
                    compare(
                        *(
                            json.loads(p.read_text(encoding="utf-8-sig"))
                            for p in (args.before, args.after)
                        )
                    )
                )
            )
            return 0
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(sys.stderr):
            text, code = scan(args, tmp)
        print(text)
        return code
    except (
        OSError,
        LookupError,
        ArithmeticError,
        ValueError,
        TypeError,
        AttributeError,
        RuntimeError,
        ImportError,
    ) as exc:
        print(
            "RepoCooked failed. Check inputs and installation.",
            type(exc).__name__,
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())

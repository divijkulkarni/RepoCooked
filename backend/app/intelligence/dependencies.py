"""Read-only manifest and dependency extraction across ecosystems (never executes code)."""

from __future__ import annotations

import json
import re
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import ParseError

from app.core.security import redact_secrets
from app.intelligence.lock_graph import lock_graph

_REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*([=<>!~]=?.*)?$")


def _parse_requirements_txt(path: Path, rel: str, gaps=None) -> list[dict[str, str]]:
    deps: list[dict[str, str]] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if gaps is not None:
            if not _REQ_LINE_RE.fullmatch(line) or line.startswith("-"):
                gaps["Unsupported requirement declaration"] += 1
            elif not re.fullmatch(
                r"[A-Za-z0-9_.-]+(?:\[[^]]+\])?\s*==\s*[0-9][a-zA-Z0-9.+_-]*", line
            ):
                gaps["Requirement without exact version"] += 1
        if line.startswith(("-", "http://", "https://", "git+")):
            continue
        m = _REQ_LINE_RE.match(line)
        if m:
            deps.append(
                {
                    "ecosystem": "pypi",
                    "name": m.group(1),
                    "version": (m.group(2) or "unpinned").strip(),
                    "scope": "runtime",
                    "manifest": rel,
                }
            )
    return deps


def _parse_pyproject_toml(path: Path, rel: str) -> list[dict[str, str]]:
    deps: list[dict[str, str]] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError, RecursionError, ImportError, ParseError):
        return deps
    project = data.get("project")
    if not isinstance(project, dict) or not isinstance(
        project.get("dependencies"), list
    ):
        return deps
    proj_deps = project["dependencies"]
    for spec in proj_deps:
        if isinstance(spec, str):
            m = _REQ_LINE_RE.match(spec.strip())
            if m:
                deps.append(
                    {
                        "ecosystem": "pypi",
                        "name": m.group(1),
                        "version": (m.group(2) or "unpinned").strip(),
                        "scope": "runtime",
                        "manifest": rel,
                    }
                )
    return deps


def _parse_package_json(path: Path, rel: str) -> list[dict[str, str]]:
    deps: list[dict[str, str]] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError, RecursionError, ImportError, ParseError):
        return deps
    if not isinstance(data, dict):
        return deps
    for key, scope in (("dependencies", "runtime"), ("devDependencies", "dev")):
        section = data.get(key) or {}
        if isinstance(section, dict):
            for name, ver in section.items():
                deps.append(
                    {
                        "ecosystem": "npm",
                        "name": str(name),
                        "version": str(ver),
                        "scope": scope,
                        "manifest": rel,
                    }
                )
    return deps


def _parse_go_mod(path: Path, rel: str) -> list[dict[str, str]]:
    deps: list[dict[str, str]] = []
    in_require = False
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("//", 1)[0].strip()
        if line == "require (":
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if line.startswith("require ") and not in_require:
            parts = line.split()
            if len(parts) >= 3:
                deps.append(
                    {
                        "ecosystem": "go",
                        "name": parts[1],
                        "version": parts[2],
                        "scope": "runtime",
                        "manifest": rel,
                    }
                )
        elif in_require and line:
            parts = line.split()
            if len(parts) >= 2:
                deps.append(
                    {
                        "ecosystem": "go",
                        "name": parts[0],
                        "version": parts[1],
                        "scope": "runtime",
                        "manifest": rel,
                    }
                )
    return deps


def _parse_composer_json(path: Path, rel: str) -> list[dict[str, str]]:
    deps: list[dict[str, str]] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError, RecursionError, ImportError, ParseError):
        return deps
    if not isinstance(data, dict):
        return deps
    for key, scope in (("require", "runtime"), ("require-dev", "dev")):
        section = data.get(key) or {}
        if isinstance(section, dict):
            for name, ver in section.items():
                deps.append(
                    {
                        "ecosystem": "composer",
                        "name": str(name),
                        "version": str(ver),
                        "scope": scope,
                        "manifest": rel,
                    }
                )
    return deps


def _parse_pom_xml(path: Path, rel: str) -> list[dict[str, str]]:
    deps: list[dict[str, str]] = []
    try:
        # Use defusedxml if available to guard against XXE
        import defusedxml.ElementTree as SafeET

        tree = SafeET.parse(str(path))
    except (OSError, ValueError, RecursionError, ImportError, ParseError):
        return deps
    root = tree.getroot()
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}", 1)[0] + "}"
    for dep in root.findall(f".//{ns}dependency"):
        group = dep.findtext(f"{ns}groupId") or ""
        artifact = dep.findtext(f"{ns}artifactId") or ""
        ver = dep.findtext(f"{ns}version") or "managed"
        if artifact:
            name = f"{group}:{artifact}" if group else artifact
            deps.append(
                {
                    "ecosystem": "maven",
                    "name": name,
                    "version": ver,
                    "scope": "runtime",
                    "manifest": rel,
                }
            )
    return deps


def _parse_cargo(path, rel):
    try:
        data = tomllib.loads(path.read_text(encoding="utf8", errors="replace"))
    except (ValueError, OSError, RecursionError):
        return []
    rows = []
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        section = data.get(key)
        if not isinstance(section, dict):
            continue
        for name, spec in section.items():
            if isinstance(spec, dict):
                name = spec.get("package", name)
                spec = spec.get("version", "workspace or source")
            if isinstance(name, str) and isinstance(spec, str):
                rows.append(
                    {
                        "ecosystem": "cargo",
                        "name": name,
                        "version": spec,
                        "scope": key.split("-")[0] if "-" in key else "runtime",
                        "manifest": rel,
                    }
                )
    return rows


def _parse_gemfile_lock(path, rel):
    rows = []
    for line in path.read_text(encoding="utf8", errors="replace").splitlines():
        match = re.fullmatch(r"    ([\w.-]+) \(([0-9][\w.-]*)\)", line)
        if match:
            rows.append(
                {
                    "ecosystem": "gem",
                    "name": match[1],
                    "version": match[2],
                    "scope": "locked",
                    "manifest": rel,
                }
            )
    return rows


def extract_dependencies(
    repo_root: Path, rel_paths: list[str], max_deps: int = 5000
) -> dict[str, Any]:
    """Extract declared dependencies across supported manifests safely (read-only)."""
    all_deps: list[dict[str, str]] = []
    manifests: list[str] = []

    counts = {}
    gaps = Counter()
    total = 0
    for rel in rel_paths:
        filename = Path(rel).name.lower()
        abs_path = repo_root / rel

        extracted: list[dict[str, str]] = []
        if filename.startswith("requirements") and filename.endswith(".txt"):
            extracted = _parse_requirements_txt(abs_path, rel, gaps)
        elif filename == "pyproject.toml":
            extracted = _parse_pyproject_toml(abs_path, rel)
        elif filename == "package.json":
            extracted = _parse_package_json(abs_path, rel)
        elif filename == "go.mod":
            extracted = _parse_go_mod(abs_path, rel)
        elif filename == "composer.json":
            extracted = _parse_composer_json(abs_path, rel)
        elif filename == "cargo.toml":
            extracted = _parse_cargo(abs_path, rel)
        elif filename == "gemfile.lock":
            extracted = _parse_gemfile_lock(abs_path, rel)
        elif filename == "pom.xml":
            extracted = _parse_pom_xml(abs_path, rel)

        if extracted:
            manifests.append(rel)
            for row in extracted:
                total += 1
                key = row["ecosystem"]
                counts[key] = counts.get(key, 0) + 1
                if len(all_deps) >= max_deps:
                    continue
                if re.search(r"://|git@|^file:|^data:", row["version"], re.IGNORECASE):
                    row["version"] = "source reference withheld"
                all_deps.append(
                    {
                        k: redact_secrets(
                            v.replace("\x00", "").encode("utf8", "replace").decode()
                        )[:512]
                        for k, v in row.items()
                    }
                )

    graph = lock_graph(repo_root, rel_paths)
    if gaps:
        graph["issues"].update(gaps)
        graph["coverage"] = "partial"
    return {
        "total": total,
        "manifests": manifests,
        "by_ecosystem": counts,
        "graph": graph,
        "items": all_deps,
        "truncated": total > len(all_deps),
    }

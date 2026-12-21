"""Read-only manifest and dependency extraction across ecosystems (never executes code)."""

from __future__ import annotations

import json
import re
import tomllib
from xml.etree.ElementTree import ParseError
from pathlib import Path
from typing import Any

_REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*([=<>!~]=?.*)?$")


def _parse_requirements_txt(path: Path, rel: str) -> list[dict[str, str]]:
    deps: list[dict[str, str]] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "http://", "https://", "git+")):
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
    if not isinstance(project, dict) or not isinstance(project.get("dependencies"), list):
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
                deps.append({"ecosystem": "go", "name": parts[1], "version": parts[2], "scope": "runtime", "manifest": rel})
        elif in_require and line:
            parts = line.split()
            if len(parts) >= 2:
                deps.append({"ecosystem": "go", "name": parts[0], "version": parts[1], "scope": "runtime", "manifest": rel})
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
                deps.append({"ecosystem": "composer", "name": str(name), "version": str(ver), "scope": scope, "manifest": rel})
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
            deps.append({"ecosystem": "maven", "name": name, "version": ver, "scope": "runtime", "manifest": rel})
    return deps


def extract_dependencies(repo_root: Path, rel_paths: list[str], max_deps: int = 200) -> dict[str, Any]:
    """Extract declared dependencies across supported manifests safely (read-only)."""
    all_deps: list[dict[str, str]] = []
    manifests: list[str] = []

    for rel in rel_paths:
        filename = Path(rel).name.lower()
        abs_path = repo_root / rel
        if not abs_path.is_file():
            continue

        extracted: list[dict[str, str]] = []
        if filename.startswith("requirements") and filename.endswith(".txt"):
            extracted = _parse_requirements_txt(abs_path, rel)
        elif filename == "pyproject.toml":
            extracted = _parse_pyproject_toml(abs_path, rel)
        elif filename == "package.json":
            extracted = _parse_package_json(abs_path, rel)
        elif filename == "go.mod":
            extracted = _parse_go_mod(abs_path, rel)
        elif filename == "composer.json":
            extracted = _parse_composer_json(abs_path, rel)
        elif filename == "pom.xml":
            extracted = _parse_pom_xml(abs_path, rel)

        if extracted:
            manifests.append(rel)
            all_deps.extend(extracted)

    by_ecosystem: dict[str, int] = {}
    for d in all_deps:
        by_ecosystem[d["ecosystem"]] = by_ecosystem.get(d["ecosystem"], 0) + 1

    return {
        "total": len(all_deps),
        "manifests": manifests,
        "by_ecosystem": by_ecosystem,
        "items": all_deps[:max_deps],
        "truncated": len(all_deps) > max_deps,
    }

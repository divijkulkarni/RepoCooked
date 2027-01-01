"""Bounded dependency inventory. No package manager resolution, scripts or source URLs."""

import json
import re
import tomllib
from collections import defaultdict, deque
from pathlib import Path

from app.core.security import redact_secrets

FORMATS = {
    "package-lock.json": "npm",
    "npm-shrinkwrap.json": "npm",
    "cargo.lock": "crates.io",
    "uv.lock": "PyPI",
    "poetry.lock": "PyPI",
    "composer.lock": "Packagist",
}
UNSUPPORTED = {
    "yarn.lock",
    "pnpm-lock.yaml",
    "gemfile.lock",
    "pipfile.lock",
    "go.sum",
    "packages.lock.json",
    "gradle.lockfile",
    "bun.lock",
    "bun.lockb",
}
NAME = re.compile(r"@?[\w.-]+(?:/[\w.-]+)?", re.ASCII)
VERSION = re.compile(r"v?[0-9][a-zA-Z0-9.+_-]{0,95}")


def _mapping(value):
    if not isinstance(value, dict):
        raise TypeError("invalid map")
    return value


def _npm(data, add, edge, note, nodes):
    packages = _mapping(data["packages"])
    locations = {}
    workspaces = {}
    for key, pkg in packages.items():
        _mapping(pkg)
        if not key:
            continue
        if (
            len(key) > 1024
            or any(part in {"", ".", ".."} for part in key.split("/"))
            or "\\" in key
            or ":" in key
        ):
            note("Unsupported package location")
            continue
        if pkg.get("link"):
            continue
        installed = key.rsplit("node_modules/", 1)[-1]
        local = not (key.startswith("node_modules/") or "/node_modules/" in key)
        name = pkg.get("name", None if local else installed)
        try:
            idx = add(name, pkg.get("version"))
        except ValueError:
            note("Missing or invalid package identity")
            continue
        locations[key] = idx
        if local:
            nodes[idx]["workspace"] = True
            workspaces[key] = idx
            edge(None, idx)
        elif name != installed:
            nodes[idx]["alias"] = redact_secrets(installed)[:214]
            # Registry identity comes from the locked package. Resolve edges by alias.
            if not NAME.fullmatch(installed):
                note("Invalid alias location")
    for key, pkg in packages.items():
        if pkg.get("link"):
            target = pkg.get("resolved")
            if (
                isinstance(target, str)
                and target in workspaces
                and key.startswith("node_modules/")
            ):
                locations[key] = workspaces[target]
            else:
                note("Unresolved workspace link")
    if not packages:
        note("Empty package map")
    if "" not in packages:
        note("Missing root package")
    for key, pkg in packages.items():
        if key and key not in locations:
            continue
        for section in ("dependencies", "optionalDependencies", "peerDependencies") + (
            ("devDependencies",) if not key or key in workspaces else ()
        ):
            for name in _mapping(pkg.get(section, {})):
                if not NAME.fullmatch(name):
                    note("Invalid package name")
                    continue
                parent = key
                while True:
                    child = locations.get(
                        (parent + "/" if parent else "") + "node_modules/" + name
                    )
                    if child is not None:
                        spec = pkg[section][name]
                        if isinstance(spec, str) and spec.startswith("npm:"):
                            alias_target = spec[4:]
                            target, sep, _ = alias_target.rpartition("@")
                            if not sep or not target:
                                target = alias_target
                            if nodes[child]["name"] != target:
                                nodes[child]["unverified_alias"] = True
                                note("Alias target does not match locked identity")
                        edge(locations.get(key), child)
                        break
                    if not parent:
                        note("Unresolved dependency")
                        break
                    parent = parent.rpartition("/node_modules/")[0]


def _other(root, rel, eco, data, add, edge, note):
    composer = eco == "Packagist"
    cargo = eco == "crates.io"
    rows = (
        data.get("package")
        if not composer
        else data["packages"] + data.get("packages-dev", [])
    )
    if not isinstance(rows, list):
        raise TypeError("invalid lock")
    aliases = defaultdict(list)
    entries = []

    def normalize(name):
        return re.sub("[-_.]+", "-", name.lower()) if eco == "PyPI" else name

    for pkg in rows:
        _mapping(pkg)
        local = (cargo and "source" not in pkg) or (
            eco == "PyPI"
            and isinstance(pkg.get("source"), dict)
            and any(
                x in pkg["source"] for x in ("editable", "virtual", "directory", "path")
            )
        )
        if (
            pkg.get("optional-dependencies")
            or pkg.get("dev-dependencies")
            or pkg.get("resolution-markers")
        ):
            note(
                "Optional, development or conditional relationships not fully resolved"
            )
        idx = None if local else add(pkg["name"], pkg.get("version"))
        if idx is not None:
            aliases[normalize(pkg["name"])].append((idx, pkg["version"]))
        entries.append((idx, pkg))

    def connect(idx, name, version=None):
        if composer and (name == "php" or name.startswith(("ext-", "lib-"))):
            return
        matches = aliases[normalize(name)]
        if version:
            matches = [r for r in matches if r[1] == version]
        if len(matches) == 1:
            edge(idx, matches[0][0])
        else:
            note("Unresolved or ambiguous dependency")

    for idx, pkg in entries:
        deps = pkg.get("require" if composer else "dependencies", {})
        if not isinstance(deps, (list, dict)):
            raise TypeError("invalid edges")
        for dep in deps:
            if isinstance(dep, dict):
                connect(idx, dep["name"], dep.get("version"))
            elif cargo:
                args = dep.split()
                connect(idx, args[0], args[1] if len(args) > 1 else None)
            else:
                connect(idx, dep)
    parent = Path(rel).parent
    if composer:
        obj = json.loads((root / parent / "composer.json").read_text(encoding="utf8"))
        for field in ("require", "require-dev"):
            for name in _mapping(obj.get(field, {})):
                connect(None, name)
    elif Path(rel).name.lower() == "poetry.lock":
        obj = tomllib.loads(
            (root / parent / "pyproject.toml").read_text(encoding="utf8")
        )
        tools = obj.get("tool", {}).get("poetry", {})
        for name in tools.get("dependencies", {}):
            if name != "python":
                connect(None, name)
        for spec in obj.get("project", {}).get("dependencies", []):
            connect(None, re.match(r"[\w.-]+", spec)[0])
        note("Optional groups and environment markers not resolved")


def lock_graph(root, paths):
    nodes, links, locks = [], [], []
    issues = defaultdict(int)
    roots = set()

    def note(reason):
        issues[reason] += 1

    for rel in paths:
        filename = Path(rel).name.lower()
        if filename in UNSUPPORTED:
            note("Unsupported graph format: " + filename)
        if filename not in FORMATS:
            continue
        if len(locks) >= 60:
            note("Lockfile limit reached")
            break
        eco = FORMATS[filename]
        locks.append(redact_secrets(rel))

        def add(name, version, eco=eco):
            if (
                not isinstance(name, str)
                or len(name) > 214
                or not NAME.fullmatch(name)
                or not isinstance(version, str)
                or not VERSION.fullmatch(version)
            ):
                raise ValueError("invalid package identity")
            if len(nodes) >= 5000:
                raise OverflowError
            idx = len(nodes)
            nodes.append(
                {
                    "id": idx,
                    "ecosystem": eco,
                    "name": redact_secrets(name),
                    "version": version,
                    "lock": locks[-1],
                    "depth": None,
                }
            )
            return idx

        def edge(parent, child):
            if parent is None:
                roots.add(child)
            else:
                if len(links) >= 20000:
                    raise OverflowError
                links.append([parent, child])

        try:
            text = (root / rel).read_text(encoding="utf-8-sig")
            if eco == "npm":
                _npm(_mapping(json.loads(text)), add, edge, note, nodes)
            else:
                data = json.loads(text) if eco == "Packagist" else tomllib.loads(text)
                _other(root, rel, eco, _mapping(data), add, edge, note)
        except OverflowError:
            note("Graph budget exceeded")
            break
        except (
            ValueError,
            AttributeError,
            KeyError,
            IndexError,
            TypeError,
            OSError,
            RecursionError,
        ):
            note("Malformed, unsupported or incomplete lockfile")
    children = defaultdict(list)
    for parent, child in links:
        children[parent].append(child)
    queue = deque((idx, 1) for idx in roots)
    while queue:
        idx, depth = queue.popleft()
        if nodes[idx]["depth"] is not None:
            continue
        nodes[idx]["depth"] = depth
        queue.extend((child, depth + 1) for child in children[idx])
    if any(item["depth"] is None for item in nodes):
        note("Packages without a resolved path to a root")
    return {
        "nodes": nodes,
        "edges": links,
        "locks": locks,
        "issues": dict(issues),
        "coverage": "partial"
        if issues
        else "parsed"
        if locks
        else "no supported lockfile",
        "advisories": "not requested",
    }

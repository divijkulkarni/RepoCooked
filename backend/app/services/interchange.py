"""Source-free exports built from persisted, account-checked scan data."""

import re
from pathlib import PurePosixPath
from urllib.parse import quote

from app.core.security import redact_secrets
from app.services.report_service import _coverage


def identity(f):
    """Group equivalent occurrences without line numbers. Keep original fingerprints too."""
    import json
    from hashlib import sha256

    fields = [
        f.analyzer,
        f.rule_id,
        f.file_path.replace(chr(92), "/"),
        f.cwe_id,
        "" if f.is_secret else f.title,
    ]
    return sha256(json.dumps(fields, ensure_ascii=True).encode()).hexdigest()


def sarif(scan, findings):
    results = []
    for f in findings:
        row = {
            "ruleId": f.analyzer + "/" + redact_secrets(f.rule_id),
            "level": {"high": "error", "critical": "error", "medium": "warning"}.get(
                f.severity, "note"
            ),
            "message": {
                "text": "Potential credential exposure"
                if f.is_secret
                else redact_secrets(f.title)
            },
            "partialFingerprints": {
                "repoCooked/v1": f.fingerprint,
                "repoCookedStable/v2": identity(f),
            },
            "properties": {
                "exposure": (getattr(f, "context_info", None) or {}).get("exposure"),
                "severity": f.severity,
                "confidence": f.confidence,
                "risk": f.risk_score,
            },
        }
        path = PurePosixPath(f.file_path.replace("\\", "/"))
        if (
            path.parts
            and not path.is_absolute()
            and ".." not in path.parts
            and ":" not in str(path)
        ):
            row["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": quote(redact_secrets(path.as_posix()))
                        },
                        "region": {"startLine": max(1, f.start_line)},
                    }
                }
            ]
        results.append(row)
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "RepoCooked"}},
                "properties": {
                    "exposure": (getattr(scan, "intelligence_summary", None) or {}).get(
                        "exposure"
                    ),
                    "coverage": _coverage(scan),
                    "status": scan.status,
                },
                "results": results,
            }
        ],
    }


def sbom(scan):
    deps = (scan.intelligence_summary or {}).get("dependencies") or {}
    components, edges = [], {}
    for i, dep in enumerate(deps.get("items", [])):
        manifest = redact_secrets(dep["manifest"])
        if manifest not in edges:
            ref = f"manifest-{len(edges)}"
            edges[manifest] = {"ref": ref, "dependsOn": []}
            components.append({"type": "file", "name": manifest, "bom-ref": ref})
        ref = f"component-{i}"
        edges[manifest]["dependsOn"].append(ref)
        spec = redact_secrets(dep["version"])
        if re.search(r"://|git@|^file:|^data:", spec, re.IGNORECASE):
            spec = "source reference withheld"
        component = {
            "type": "library",
            "bom-ref": ref,
            "name": redact_secrets(dep["name"]),
            "properties": [
                {"name": "repocooked:" + field, "value": val}
                for field, val in (
                    ("ecosystem", dep["ecosystem"]),
                    ("scope", dep["scope"]),
                    ("constraint", spec),
                )
            ],
        }
        if re.fullmatch(r"(?:==)?v?\d[\w.+-]*", spec) and dep["ecosystem"] != "cargo":
            component["version"] = spec.removeprefix("==")
        components.append(component)
    graph = deps.get("graph", {})
    linked = {}
    for node in graph.get("nodes", []):
        manifest = node["lock"]
        if manifest not in edges:
            ref = f"manifest-{len(edges)}"
            edges[manifest] = {"ref": ref, "dependsOn": []}
            components.append({"type": "file", "name": manifest, "bom-ref": ref})
        ref = f"locked-{node['id']}"
        components.append(
            {
                "type": "library",
                "name": node["name"],
                "version": node["version"],
                "bom-ref": ref,
                "properties": [
                    {"name": "repocooked:ecosystem", "value": node["ecosystem"]}
                ],
            }
        )
        if node["depth"] == 1:
            edges[manifest]["dependsOn"].append(ref)
        linked[node["id"]] = {"ref": ref, "dependsOn": []}
    for src, dst in graph.get("edges", []):
        refs = linked[src]["dependsOn"]
        if linked[dst]["ref"] not in refs:
            refs.append(linked[dst]["ref"])
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "properties": [
                {
                    "name": "repocooked:scope",
                    "value": "Imported declarations and supported lock entries only",
                },
                {
                    "name": "repocooked:truncated",
                    "value": str(bool(deps.get("truncated"))).lower(),
                },
                {
                    "name": "repocooked:skippedFiles",
                    "value": str(_coverage(scan)["skipped_files"]),
                },
                {
                    "name": "repocooked:graphCoverage",
                    "value": graph.get("coverage", "not recorded"),
                },
            ]
        },
        "components": components,
        "dependencies": list(edges.values()) + list(linked.values()),
    }

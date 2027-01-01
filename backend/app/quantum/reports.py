"""Metadata-only reports. Never copy source, cert subjects, key bytes or literals."""

from urllib.parse import quote

from sqlalchemy import select

from .models import Asset, Inventory


def records(db, sid):
    return list(
        db.scalars(
            select(Asset.data).where(Asset.scan_id == sid).order_by(Asset.ordinal)
        )
    )


def cbom(summary, rows):
    def props(obj):
        return [
            {"name": "repocooked:" + key, "value": str(value)}
            for key, value in obj.items()
            if value is not None
        ]

    components = []
    for i, r in enumerate(rows):
        item = {
            "bom-ref": f"asset-{i}",
            "name": r["name"],
            "type": "cryptographic-asset",
            "properties": props(
                {**r, "reference_url": summary["references"][r["reference"]]}
            ),
        }
        if r["kind"] in {"dependency", "import"}:
            item["type"] = "library"
        else:
            kind = (
                "certificate"
                if r["kind"] == "certificate"
                else "protocol"
                if r["name"] == "TLS"
                else "related-crypto-material"
                if r["kind"] in {"public key", "metadata"}
                else "algorithm"
            )
            item["cryptoProperties"] = {"assetType": kind}
            if kind == "algorithm":
                item["cryptoProperties"]["algorithmProperties"] = {
                    "primitive": {
                        "signature": "signature",
                        "key agreement": "key-agree",
                        "hash": "hash",
                        "authentication": "mac",
                        "key derivation": "kdf",
                    }.get(r["role"], "unknown")
                    if r["name"] != "ML-KEM"
                    else "kem"
                }
        components.append(item)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": components,
        "metadata": {
            "properties": props(
                {
                    "classification": summary["version"],
                    "limitations": " ".join(summary["limitations"]),
                    "limited": summary["limited"],
                    "unsupported": summary["unsupported"],
                    "skipped": summary["skipped"],
                    "scope": "Observed occurrences. Library references are not proof of use.",
                }
            )
        },
    }


def attach(db, scan, payload, fmt):
    profile = (scan.job_options or {}).get("profile", "standard")
    if profile == "standard":
        return payload
    inv = db.get(Inventory, scan.id)
    if not inv or not inv.summary:
        return payload
    rows = records(db, scan.id)
    if fmt == "json":
        payload["quantum"] = {"summary": inv.summary, "assets": rows}
        if profile == "quantum":
            payload["scan"].update(
                overall_risk_score=None,
                overall_severity=None,
                risk_scoring_method=None,
                coverage=None,
            )
        return payload
    run = {
        "tool": {
            "driver": {
                "name": "RepoCooked Quantum Readiness",
                "version": inv.summary["version"],
            }
        },
        "properties": {
            "scope": "migration review",
            "limitations": inv.summary["limitations"],
            "limited": inv.summary["limited"],
        },
        "results": [],
    }
    for r in rows:
        physical = {"artifactLocation": {"uri": quote(r["path"])}}
        if r["line"]:
            physical["region"] = {"startLine": r["line"]}
        run["results"].append(
            {
                "ruleId": "inventory/" + r["category"],
                "level": "note",
                "message": {"text": r["name"] + " · " + r["advice"]},
                "properties": r,
                "locations": [{"physicalLocation": physical}],
            }
        )
    if profile == "quantum":
        payload["runs"] = [run]
    else:
        payload["runs"].append(run)
    return payload

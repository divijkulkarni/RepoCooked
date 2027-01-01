"""Exercise CLI and validate the SARIF subset plus the CycloneDX 1.5 schema."""

import json
import subprocess
import sys
from pathlib import Path

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

root = Path(__file__).resolve().parents[1]


def export(fmt):
    raw = subprocess.check_output(
        [
            sys.executable,
            "-I",
            str(root / "backend/repocooked.py"),
            "scan",
            str(root / "sample-repositories/vuln-python-app"),
            "--format",
            fmt,
        ],
        text=True,
        timeout=100,
    )
    return json.loads(raw)


report = export("sarif")
assert report["version"] == "2.1.0"
(run,) = report["runs"]
assert run["tool"]["driver"]["name"] == "RepoCooked" and run["results"]
for result in run["results"]:
    assert (
        result["ruleId"]
        and result["message"]["text"]
        and result["level"] in ("error", "warning", "note")
    )
    assert len(result["partialFingerprints"]["repoCookedStable/v2"]) == 64
    for loc in result.get("locations", []):
        path = loc["physicalLocation"]
        assert path["region"]["startLine"] >= 1 and not path["artifactLocation"][
            "uri"
        ].startswith("/")
bom = export("sbom")
error = JsonStrictValidator(SchemaVersion.V1_5).validate_str(json.dumps(bom))
assert error is None, str(error)[:200]
refs = {row["bom-ref"] for row in bom["components"]}
assert refs and len(refs) == len(bom["components"])
assert all(
    row["ref"] in refs and set(row["dependsOn"]) <= refs for row in bom["dependencies"]
)
print("SARIF checks and CycloneDX schema passed", len(run["results"]), len(refs))

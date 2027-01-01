"""Validate an exported CBOM or a real sample via FastAPI. Uses the existing CI validation extra."""

import json
import os
import sys
import tempfile
from pathlib import Path

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator


def fixture():
    with tempfile.TemporaryDirectory() as d:
        os.environ.update(
            APP_ENV="test",
            ALLOW_LOCAL_SAMPLES="true",
            SAMPLES_DIR=d,
            AI_PROVIDER="deterministic",
            DATABASE_URL="sqlite:///" + Path(d, "verify.db").as_posix(),
        )
        root = Path(d, "inventory")
        root.mkdir()
        (root / "config.conf").write_text("ssl_protocols TLSv1.3;")
        (root / "uses.py").write_text(
            "import hashlib\nhashlib.sha256(value)\noqs.KeyEncapsulation('ML-KEM-768')\n"
        )
        (root / "requirements.txt").write_text("cryptography==44.0.0")
        (root / "unparsed.pem").write_text(
            "-----BEGIN CERTIFICATE-----\nNOT_A_CERTIFICATE"
        )
        sys.path.insert(0, str(Path(__file__).resolve().parent / "tests"))
        from asgi_client import TestClient

        from app.core.database import engine
        from app.main import app

        try:
            with TestClient(app) as client:
                job = client.post(
                    "/api/scans",
                    json={"profile": "quantum", "sample_name": "inventory"},
                ).json()
                response = client.get("/api/quantum/" + job["id"] + "/cbom")
                assert response.status_code == 200
                assert "NOT_A_CERTIFICATE" not in response.text
                assert {"ML-KEM", "SHA-2", "TLS", "cryptography"} <= {
                    x["name"] for x in response.json()["components"]
                }
                return response.text
        finally:
            engine.dispose()


if __name__ == "__main__":
    report = (
        Path(sys.argv[1]).read_text(encoding="utf8") if len(sys.argv) > 1 else fixture()
    )
    error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(report)
    if error is not None:
        raise ValueError(str(error)[:250])
    data = json.loads(report)
    assert len({x["bom-ref"] for x in data["components"]}) == len(data["components"])
    print("CycloneDX 1.6 schema passed", len(data["components"]), "components")

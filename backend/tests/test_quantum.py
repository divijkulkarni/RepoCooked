"""Public fixtures only. No fixture is executed by the inventory."""

import json
import threading
import time
import uuid
from unittest.mock import patch

import pytest
from asgi_client import TestClient

from app.core.config import get_settings
from app.main import app
from app.quantum.discovery import discover
from app.quantum.knowledge import classify
from app.services.local_jobs import LostClaim

CASES = [
    (
        "py",
        "from cryptography.hazmat.primitives.asymmetric import rsa as keys\nkeys.generate_private_key()",
        "RSA",
    ),
    ("py", "hashlib.sha384(x)", "SHA-2"),
    ("py", "hashlib.sha3_512(x)", "SHA-3"),
    ("py", "hashlib.sha1(x)", "SHA-1"),
    ("py", "hashlib.md5(x)", "MD5"),
    (
        "py",
        "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key()",
        "RSA",
    ),
    ("js", "crypto.generateKeyPairSync('rsa');", "RSA"),
    ("ts", "crypto.createHash('sha256');", "SHA-2"),
    ("java", 'class K {void f(){Signature.getInstance("SHA256withECDSA");}}', "ECDSA"),
    ("go", "package k\nfunc f(){rsa.GenerateKey(reader, 2048)}", "RSA"),
    ("rs", "fn main(){ RsaPrivateKey::new(rng, bits); }", "RSA"),
    ("c", "int f(){ RSA_new(); }", "RSA"),
    ("cpp", "int main(){EVP_aes_256_gcm();}", "AES"),
    ("conf", "ssl_protocols TLSv1.3;", "TLS"),
    ("py", "hashlib.pbkdf2_hmac('sha256',x,y,1)", "PBKDF2"),
    ("py", "oqs.KeyEncapsulation('ML-KEM-768')", "ML-KEM"),
    ("py", "oqs.Signature('ML-DSA-65')", "ML-DSA"),
    ("py", "oqs.Signature('SLH-DSA-SHA2-128s')", "SLH-DSA"),
    ("py", "oqs.KeyEncapsulation('X25519MLKEM768')", "Hybrid"),
    ("py", "ec.ECDH()", "ECDH"),
    ("py", "dsa.generate_private_key()", "DSA"),
    ("py", "dh.generate_parameters()", "DH"),
    ("py", "ec.generate_private_key()", "ECC"),
]
NEGATIVE = [
    ("py", "# rsa.generate_private_key()"),
    ("js", "console.log('AES and RSA');"),
    ("py", "message='rsa.generate_private_key()'"),
    ("ts", "const rsa = 123;"),
    ("java", "class RSA {}"),
    ("go", "package main\n// crypto.GenerateKey()"),
    ("rs", "// RsaPrivateKey::new()"),
    ("cpp", "// RSA_new();"),
    ("c", "/* EVP_aes_256_gcm(); */"),
    ("conf", "# ssl_protocols TLSv1.2;"),
]


def detect(ext, code):
    return discover("fixture." + ext, code.encode(), lambda: None)[0]


@pytest.mark.parametrize("ext,code,name", CASES)
def test_positive(ext, code, name):
    assert any(
        x["name"] == name and x["kind"] != "import" and x["line"] >= 1
        for x in detect(ext, code)
    )


@pytest.mark.parametrize("ext,code", NEGATIVE)
def test_negative(ext, code):
    assert not detect(ext, code)


def test_no_material():
    label = "PRIVATE KEY"
    assert not detect("pem", f"-----BEGIN {label}-----\nDO_NOT_COPY")
    assert "DO_NOT_COPY" not in json.dumps(
        detect("py", "hashlib.sha256(b'DO_NOT_COPY')")
    )
    assert (
        detect("crt", "-----BEGIN CERTIFICATE-----\ninvalid")[0]["confidence"] == "low"
    )


def test_guidance():
    assert "ML-KEM" not in classify("ECDSA", "signature")[2]
    assert "ML-DSA" not in classify("ECDH", "key agreement")[2]


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "samples_dir", tmp_path)
    root = tmp_path / ("pq-" + uuid.uuid4().hex)
    root.mkdir()
    (root / "a.py").write_text("rsa.generate_private_key()\n")
    (root / "b.js").write_text("crypto.createHash('sha256');\n")
    with TestClient(app) as c:

        def scan(profile="quantum", mode="auto"):
            res = c.post(
                "/api/scans",
                json={
                    "profile": profile,
                    "sample_name": root.name,
                    "scan_mode": mode,
                    "selected_analyzers": ["ruff"],
                },
            )
            assert res.status_code == 202, res.text[:170]
            sid = res.json()["id"]
            detail = c.get("/api/scans/" + sid).json()
            assert detail["status"] == "completed", detail.get("error_message")
            return sid

        yield root, c, scan


def test_only_and_modes(project):
    _root, c, scan = project
    standard = scan("standard")
    before = c.get("/api/dashboard/summary").json()["total_scans"]
    with (
        patch(
            "app.services.scan_service.get_all_adapters",
            side_effect=AssertionError("security ran"),
        ),
        patch(
            "app.services.scan_service.inspect_origins",
            side_effect=AssertionError("ML ran"),
        ),
    ):
        sid = scan()
    detail = c.get("/api/scans/" + sid).json()
    assert detail["overall_risk_score"] is None and not detail["analyzer_statuses"]
    assert c.get("/api/dashboard/summary").json()["total_scans"] == before
    assert c.get("/api/quantum/" + standard).status_code == 404
    assert c.get("/api/quantum/" + sid + "?size=1&page=2").json()["matches"] == 2
    assert (
        c.get("/api/quantum/" + sid + "?q=RSA&category=transition").json()["matches"]
        == 1
    )
    assert c.get("/api/quantum/" + sid + "?size=101").status_code == 422
    with patch("app.quantum.routes.account", return_value="another"):
        assert c.get("/api/quantum/" + sid + "/cbom").status_code == 404
        assert c.get("/api/quantum").json() == []
    both = scan("comprehensive")
    assert c.get("/api/scans/" + both).json()["analyzer_statuses"]
    assert len(c.get("/api/reports/" + both + "?format=sarif").json()["runs"]) == 2
    assert (
        len(c.get("/api/reports/" + sid + "?format=json").json()["quantum"]["assets"])
        == 2
    )


def test_cache(project):
    root, c, scan = project

    def run(mode="auto"):
        return c.get("/api/quantum/" + scan(mode=mode)).json()["summary"]

    first = run()
    assert run()["reused"] == 2
    (root / "a.py").unlink()
    (root / "new.py").write_text("hashlib.sha256(x)")
    stats = run()
    assert (
        stats["reused"] == 1
        and stats["removed"] == 1
        and stats["counts"].get("transition", 0) == 0
    )
    assert run("verify")["verified"] and run("full")["reused"] == 0
    with patch("app.quantum.engine.signature", return_value="changed"):
        assert run()["reused"] == 0
    assert first["score"] is not None


def test_gaps(project):
    root, c, scan = project
    (root / "large.py").write_text("a" * 300000)
    (root / "bad.py").write_text("rsa.generate_private_key(")
    (root / "no.swift").write_text("let rsa = 1")
    stats = c.get("/api/quantum/" + scan()).json()["summary"]
    assert stats["unsupported"] == 1 and stats["limited"] and stats["score"] is None


def test_dependency(project):
    root, c, scan = project
    (root / "package-lock.json").write_text(
        json.dumps(
            {
                "packages": {
                    "": {"dependencies": {"crypto-js": "1"}},
                    "node_modules/crypto-js": {
                        "version": "1",
                        "dependencies": {"tweetnacl": "2"},
                    },
                    "node_modules/tweetnacl": {"version": "2"},
                }
            }
        )
    )
    data = c.get("/api/quantum/" + scan()).json()
    assert {r["role"] for r in data["items"] if r["kind"] == "dependency"} == {
        "direct",
        "transitive",
    }


def test_cancel_and_deadline():
    from app.quantum.engine import analyze

    stop = threading.Event()
    with pytest.raises(TimeoutError):
        analyze(None, None, None, None, None, stop, time.monotonic() - 1)
    stop.set()
    with pytest.raises(LostClaim):
        analyze(None, None, None, None, None, stop, time.monotonic() + 10)


def test_cap_and_empty(project, monkeypatch):
    root, c, scan = project
    with patch("app.quantum.engine.LIMIT", 1):
        stats = c.get("/api/quantum/" + scan()).json()["summary"]
        assert stats["limited"] and stats["total"] == 1 and stats["score"] is None
    (root / "a.py").write_text("x=1")
    (root / "b.js").write_text("const x=42;")
    stats = c.get("/api/quantum/" + scan()).json()["summary"]
    assert stats["total"] == 0 and stats["score"] is None


def test_sarif_and_cbom(project):
    root, c, scan = project
    (root / "private.pem").write_text("-----BEGIN PRIVATE KEY-----\\nDO_NOT_COPY")
    sid = scan()
    for url in [
        "/api/quantum/" + sid + "/cbom",
        "/api/reports/" + sid + "?format=json",
        "/api/reports/" + sid + "?format=sarif",
    ]:
        response = c.get(url)
        assert response.status_code == 200 and "DO_NOT_COPY" not in response.text
        data = response.json()
        if "runs" in data:
            assert (
                len(data["runs"]) == 1
                and data["runs"][0]["results"][0]["level"] == "note"
            )
        elif "components" in data:
            assert (
                data["specVersion"] == "1.6"
                and data["components"][0]["cryptoProperties"]["assetType"]
                == "algorithm"
            )
        else:
            assert data["scan"]["overall_risk_score"] is None


def test_metadata_only_does_not_probe(project):
    _, c, _ = project
    with patch(
        "app.api.routes._availability",
        side_effect=AssertionError("unexpected tool probe"),
    ):
        assert c.get("/api/settings/status?probe=false").json()["analyzers"] == []


def test_invalid_cache(project):
    from app.core.database import SessionLocal
    from app.quantum.models import Inventory

    _root, c, scan = project
    sid = scan()
    with SessionLocal.begin() as db:
        record = db.get(Inventory, sid)
        record.snapshot = {**record.snapshot, "check": "invalid"}
    assert c.get("/api/quantum/" + scan()).json()["summary"]["reused"] == 0


@pytest.mark.parametrize(
    "method", ["sha256sum_label", "createHashTable", "sha512Helper"]
)
def test_similar_names_are_not_algorithms(method):
    assert not detect("js", method + "(items);")


def test_java_signature_with_digest():
    rows = detect("java", 'class X{void f(){Signature.getInstance("SHA224withDSA");}}')
    assert [(r["name"], r["role"]) for r in rows] == [("DSA", "signature")]


def test_ambiguous_only_unscored(project):
    root, c, scan = project
    (root / "a.py").write_text('hashlib.new("unlisted")')
    (root / "b.js").write_text("crypto.createHash(provider)")
    data = c.get("/api/quantum/" + scan()).json()
    assert data["matches"] == 2
    assert all(r["confidence"] == "low" for r in data["items"])
    assert data["summary"]["score"] is None


def test_bad_certificate_marks_gap(project):
    root, c, scan = project
    (root / "broken.crt").write_text("-----BEGIN CERTIFICATE-----")
    result = c.get("/api/quantum/" + scan()).json()["summary"]
    assert result["partial"] == 1 and result["score"] is None


def test_auth_status_local_and_standard_independence(project):
    _, c, scan = project
    assert c.get("/api/auth/me").json() == {"authenticated": False}
    with patch(
        "app.quantum.engine.analyze", side_effect=AssertionError("unexpected inventory")
    ):
        scan("standard")


def test_unicode_and_inert_input(project):
    root, c, scan = project
    sentinel = root.parent / "unexpected-execution"
    path = "module-\u03c0.py"
    (root / path).write_text(
        f"from pathlib import Path\nPath({str(sentinel)!r}).touch()\n"
        "import hashlib\nhashlib.sha512(data)\n"
    )
    for profile in ["standard", "quantum", "comprehensive"]:
        sid = scan(profile)
        if profile != "standard":
            data = c.get("/api/quantum/" + sid, params={"q": path}).json()
            assert data["matches"] >= 1 and data["items"][0]["path"] == path
            assert path in c.get(f"/api/quantum/{sid}/cbom").text
        assert not sentinel.exists()


def test_tampered_copy_no_score(project):
    from app.quantum import engine

    original = engine.analyze

    def changed(db, scan, source, *args):
        (source.root_dir / "a.py").write_text("pass")
        return original(db, scan, source, *args)

    _root, c, scan = project
    with patch("app.quantum.engine.analyze", changed):
        data = c.get("/api/quantum/" + scan()).json()
    assert data["summary"]["limited"] and data["summary"]["score"] is None


def test_unicode_download_headers(project):
    root, c, _ = project
    name = "demo-\u03c0-" + uuid.uuid4().hex
    root.rename(root.with_name(name))
    res = c.post("/api/scans", json={"sample_name": name, "profile": "quantum"})
    assert res.status_code == 202
    sid = res.json()["id"]
    download = c.get(f"/api/reports/{sid}?format=json&download=true")
    assert download.status_code == 200
    assert download.headers["content-disposition"].isascii()
    assert download.json()["repository"]["name"] == name


def test_recovery_dispatch_inventory(project):
    from asgi_client import completed_scan

    from app.api import routes

    root, c, _ = project
    scheduled = routes.local_scan

    async def deferred(sid, **kwargs):
        # Release the original slot. The real recovery loop owns dispatch.
        if kwargs:
            routes._slots.release()
        else:
            await scheduled(sid)

    with patch.object(routes, "local_scan", deferred):
        job = c.post(
            "/api/scans", json={"sample_name": root.name, "profile": "quantum"}
        )
        sid = job.raise_for_status().json()["id"]
        completed_scan(c, sid, timeout=30)
    assert c.get("/api/quantum/" + sid).json()["matches"] == 2


def test_size_change_during_ingestion(project, monkeypatch):
    from pathlib import Path

    from app.core.security import SecurityValidationError
    from app.engines.ingestion import ingest_local_sample

    root, _, _ = project
    original = Path.open

    def growing(path, *args, **kwargs):
        if path == root / "a.py" and args == ("rb",):
            with original(path, "ab") as stream:
                stream.write(b"extra")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", growing)
    with pytest.raises(SecurityValidationError, match="changed during import"):
        ingest_local_sample(root.name)


def test_public_curve_metadata():
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = ec.generate_private_key(ec.SECP256R1()).public_key()
    pem = key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    rows, gap = discover("example.pem", pem, lambda: None)
    assert not gap and len(rows) == 1
    assert rows[0]["name"] == "ECC" and rows[0]["category"] == "transition"
    assert pem.splitlines()[1].decode() not in json.dumps(rows)


def test_reuse_complete_files_next_to_partial_input(project):
    root, c, scan = project
    bad = root / "partial.py"
    bad.write_text("rsa.generate_private_key(")

    def run(mode):
        sid = scan(mode=mode)
        return c.get("/api/quantum/" + sid).json()["summary"]

    initial = run("full")
    repeat = run("auto")
    assert initial["partial"] == repeat["partial"] == 1
    assert initial["counts"] == repeat["counts"] and repeat["reused"] == 2
    assert repeat["score"] is None and repeat["limited"]
    bad.write_text("hashlib.sha256(data)")
    repaired = run("auto")
    assert repaired["reused"] == 2 and repaired["partial"] == 0
    assert repaired["counts"] == run("full")["counts"]

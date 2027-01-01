"""API integration tests and precision/recall measurement against labeled sample repos."""

from __future__ import annotations

import json
import time

import pytest
from asgi_client import TestClient

from app.engines.analyzers import get_analyzer_availability
from app.main import app


def _wait_for_scan(client: TestClient, scan_id: str, timeout_s: float = 60.0) -> dict:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        resp = client.get(f"/api/scans/{scan_id}")
        assert resp.status_code == 200
        data = resp.json()
        if data["status"] not in {"queued", "running"}:
            return data
        time.sleep(0.5)
    raise AssertionError(f"Scan {scan_id} did not finish within {timeout_s}s")


def test_health_and_validation_endpoints():
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        body = health.json()
        assert body["status"] == "ok"
        assert "bandit" in body["analyzers_available"]

        # Reject invalid/SSRF repo URL
        bad = client.post("/api/repos", json={"url": "http://localhost:8000/admin"})
        assert bad.status_code == 400

        # Accept valid public GitHub URL format (registration only, no download)
        ok = client.post(
            "/api/repos", json={"url": "https://github.com/octocat/Hello-World"}
        )
        assert ok.status_code == 201
        assert ok.json()["owner"] == "octocat"


def test_end_to_end_sample_scan_reports_and_benchmark():
    availability = {
        item["name"]: item["available"] for item in get_analyzer_availability()
    }
    if not availability.get("bandit", False):
        pytest.skip(
            "Bandit CLI is required for the Python sample benchmark; install requirements-analyzers.txt."
        )
    from app.core.config import get_settings

    manifest_path = get_settings().samples_dir / "expected_findings.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    with TestClient(app) as client:
        create_resp = client.post(
            "/api/scans",
            json={"sample_name": "vuln-python-app", "enable_ai": True},
        )
        assert create_resp.status_code == 202
        scan_id = create_resp.json()["id"]

        scan = _wait_for_scan(client, scan_id)
        assert scan["status"] == "completed", [
            (tool["name"], tool["status"]) for tool in scan["analyzer_statuses"]
        ]
        assert scan["total_findings"] > 0

        findings_resp = client.get(f"/api/findings/{scan_id}")
        assert findings_resp.status_code == 200
        findings = findings_resp.json()["findings"]
        assert len(findings) == scan["total_findings"]

        # Verify on-demand explain endpoint returns valid schema
        first_id = findings[0]["id"]
        exp_resp = client.post(f"/api/finding/{first_id}/explain")
        assert exp_resp.status_code == 200
        exp = exp_resp.json()["ai_explanation"]
        assert exp is not None
        assert "summary" in exp and "remediation_recommendation" in exp

        # Verify synthetic secret value is NEVER leaked in API or reports
        raw_json_report = client.get(f"/api/reports/{scan_id}?format=json").text
        assert "CODEGUARD_SYNTH_SECRET_do_not_use_in_prod_98765" not in raw_json_report

        html_report_resp = client.get(f"/api/reports/{scan_id}?format=html")
        assert html_report_resp.status_code == 200
        assert html_report_resp.headers.get("x-content-type-options") == "nosniff"
        assert (
            "CODEGUARD_SYNTH_SECRET_do_not_use_in_prod_98765"
            not in html_report_resp.text
        )
        assert "RepoCooked" in html_report_resp.text

        # Measure real precision/recall against labeled security findings in vuln-python-app
        # (Exclude dependency advisories & pure code-quality findings when comparing against SAST ground truth)
        security_findings = [
            f for f in findings if f["category"] in {"security", "secret"}
        ]
        expected = manifest["expected_findings"]
        clean_files = set(manifest["clean_files"])

        matched_expected = 0
        matched_finding_ids = set()
        for exp_item in expected:
            for f in security_findings:
                if f["id"] in matched_finding_ids:
                    continue
                line_ok = abs(f["start_line"] - exp_item["line"]) <= 3
                cwe_ok = (f.get("cwe_id") or "").upper() == exp_item["cwe"]
                if f["file_path"] == exp_item["file_path"] and (line_ok and cwe_ok):
                    matched_expected += 1
                    matched_finding_ids.add(f["id"])
                    break

        false_positives_on_clean = [
            f for f in security_findings if f["file_path"] in clean_files
        ]
        recall = matched_expected / len(expected) if expected else 0.0
        precision = (
            len(matched_finding_ids) / len(security_findings)
            if security_findings
            else 0.0
        )
        fpr_clean = (
            len({f["file_path"] for f in false_positives_on_clean}) / len(clean_files)
            if clean_files
            else 0.0
        )

        print(
            f"\n[BENCHMARK vuln-python-app] matched={matched_expected}/{len(expected)} "
            f"security_findings={len(security_findings)} recall={recall:.2%} "
            f"precision={precision:.2%} clean_file_fp={len(false_positives_on_clean)} (rate={fpr_clean:.2f})"
        )
        # Expect real analyzers (Bandit + Ruff) to detect the majority of Python security cases
        # and zero false positives on clean utility modules.
        assert matched_expected >= 6
        assert len(false_positives_on_clean) == 0

        # Dashboard & Settings endpoints respond cleanly
        assert client.get("/api/dashboard/summary").status_code == 200
        assert client.get("/api/settings/status").status_code == 200


def test_html_report_escapes_malicious_script_tags():
    from app.models.entities import Finding, Repository, Scan
    from app.services.report_service import build_html_report

    repo = Repository(
        id="r1",
        name="xss-test",
        owner="test",
        url="https://github.com/test/xss-test",
        default_branch="main",
    )
    scan = Scan(
        id="s1",
        repository_id="r1",
        status="completed",
        overall_risk_score=0.5,
        overall_severity="medium",
        total_findings=1,
        files_scanned=1,
        detected_languages={"primary_language": "JavaScript"},
        analyzer_statuses=[],
    )
    finding = Finding(
        id="f1",
        scan_id="s1",
        fingerprint="abc",
        rule_id="test.xss",
        title="<script>alert(1)</script>",
        description="desc <img src=x onerror=alert(2)>",
        severity="medium",
        confidence="high",
        file_path="app.js",
        start_line=1,
        end_line=1,
        analyzer="semgrep",
        evidence="<script>evil()</script>",
        code_snippet="<b>raw</b>",
        risk_score=0.5,
        remediation="Escape output.",
    )
    html = build_html_report(repo, scan, [finding])
    assert "<script>alert(1)</script>" not in html
    assert "<img src=x onerror=alert(2)>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_python_sample_labels_reference_the_labeled_statement():
    from app.core.config import get_settings

    root = get_settings().samples_dir
    manifest = json.loads((root / "expected_findings.json").read_text(encoding="utf8"))
    lines = (
        (root / manifest["sample"] / "app.py").read_text(encoding="utf8").splitlines()
    )
    markers = {
        "SQL injection query string": "query =",
        "subprocess check_output shell=True": "subprocess.check_output",
        "pickle.loads untrusted data": "pickle.loads",
        "yaml.load without SafeLoader": "yaml.load",
        "hashlib.md5 weak hash": "hashlib.md5",
        "eval dynamic code execution": "eval(",
    }
    positions = {
        row["label"]: row["line"]
        for row in manifest["expected_findings"]
        if row["file_path"] == "app.py"
    }
    for label, marker in markers.items():
        assert marker in lines[positions[label] - 1], label

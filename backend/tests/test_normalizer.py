"""Tests for analyzer output normalization and immediate secret redaction."""

import json
from pathlib import Path

from app.engines.analyzers.bandit_adapter import parse_bandit_json
from app.engines.analyzers.gitleaks_adapter import parse_gitleaks_json
from app.engines.analyzers.npm_audit_adapter import parse_npm_audit_json
from app.engines.analyzers.pip_audit_adapter import parse_pip_audit_json
from app.engines.analyzers.ruff_adapter import parse_ruff_json
from app.engines.analyzers.semgrep_adapter import parse_semgrep_json


def test_semgrep_normalization():
    raw = json.dumps(
        {
            "results": [
                {
                    "check_id": "codeguard.python.subprocess-shell-true",
                    "path": "/tmp/repo/app/routes.py",
                    "start": {"line": 12},
                    "end": {"line": 12},
                    "extra": {
                        "message": "Avoid shell=True",
                        "severity": "ERROR",
                        "lines": "subprocess.run(cmd, shell=True)",
                        "metadata": {
                            "severity": "CRITICAL",
                            "confidence": "HIGH",
                            "cwe": ["CWE-78: OS Command Injection"],
                            "owasp": ["A03:2021 - Injection"],
                        },
                    },
                }
            ]
        }
    )
    findings = parse_semgrep_json(raw, Path("/tmp/repo"))
    assert len(findings) == 1
    f = findings[0]
    assert f.analyzer == "semgrep"
    assert f.severity == "critical"
    assert f.confidence == "high"
    assert f.cwe_id == "CWE-78"
    assert f.file_path == "app/routes.py"
    assert f.risk_score >= 0.9


def test_bandit_normalization():
    raw = json.dumps(
        {
            "results": [
                {
                    "test_id": "B602",
                    "test_name": "subprocess_popen_with_shell_equals_true",
                    "issue_text": "subprocess call with shell=True",
                    "issue_severity": "HIGH",
                    "issue_confidence": "HIGH",
                    "issue_cwe": {"id": 78},
                    "filename": "C:\\tmp\\repo\\app.py",
                    "line_number": 42,
                    "line_range": [42, 43],
                    "code": "subprocess.check_output(cmd, shell=True)",
                }
            ]
        }
    )
    findings = parse_bandit_json(raw, Path("C:/tmp/repo"))
    assert len(findings) == 1
    assert findings[0].file_path == "app.py"
    assert findings[0].cwe_id == "CWE-78"
    assert findings[0].end_line == 43


def test_ruff_normalization():
    raw = json.dumps(
        [
            {
                "code": "S307",
                "message": "Use of possibly insecure function; consider using `ast.literal_eval`",
                "filename": "/tmp/repo/calc.py",
                "location": {"row": 9},
                "end_location": {"row": 9},
            }
        ]
    )
    findings = parse_ruff_json(raw, Path("/tmp/repo"))
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-94"
    assert findings[0].category == "security"


def test_gitleaks_redacts_raw_secret_immediately():
    fake_secret = "FAKE_TEST_SECRET_VALUE_998877665544"
    raw = json.dumps(
        [
            {
                "RuleID": "generic-api-key",
                "Description": "Detected generic API key",
                "Secret": fake_secret,
                "Match": f'api_key = "{fake_secret}"',
                "File": "/tmp/repo/config.py",
                "StartLine": 4,
                "EndLine": 4,
            }
        ]
    )
    findings = parse_gitleaks_json(raw, Path("/tmp/repo"))
    assert len(findings) == 1
    f = findings[0]
    assert f.is_secret is True
    assert f.severity == "critical"
    assert fake_secret not in f.evidence
    assert fake_secret not in f.code_snippet
    assert fake_secret not in f.description
    assert "REDACTED" in f.evidence


def test_pip_audit_normalization():
    raw = json.dumps(
        {
            "dependencies": [
                {
                    "name": "pyyaml",
                    "version": "5.3.1",
                    "vulns": [
                        {
                            "id": "PYSEC-2020-96",
                            "aliases": ["CVE-2020-14343"],
                            "description": "Arbitrary code execution",
                            "fix_versions": ["5.4"],
                        }
                    ],
                }
            ]
        }
    )
    findings = parse_pip_audit_json(raw, "requirements.txt")
    assert len(findings) == 1
    assert findings[0].category == "dependency"
    assert "5.4" in findings[0].remediation


def test_npm_audit_normalization():
    raw = json.dumps(
        {
            "vulnerabilities": {
                "lodash": {
                    "severity": "high",
                    "range": "<4.17.21",
                    "via": [
                        {
                            "title": "Prototype Pollution",
                            "cwe": ["CWE-1321"],
                            "url": "https://example.invalid",
                        }
                    ],
                    "fixAvailable": {"name": "lodash", "version": "4.17.21"},
                }
            }
        }
    )
    findings = parse_npm_audit_json(raw, "package-lock.json")
    assert len(findings) == 1
    assert findings[0].analyzer == "npm-audit"
    assert findings[0].cwe_id == "CWE-1321"

"""Unit tests for explainable heuristic risk scoring."""

from app.engines.risk_scorer import (
    compute_overall_scan_risk,
    compute_risk_score,
    map_score_to_severity,
)


def test_risk_formula_weights_and_labels():
    score, factors = compute_risk_score(
        severity="critical",
        confidence="high",
        file_path="app/api/routes.py",
        cwe_id="CWE-78",
        title="Command Injection",
    )
    # 0.4*1.0 + 0.3*0.95 + 0.2*0.95 + 0.1*0.90 = 0.40 + 0.285 + 0.19 + 0.09 = 0.965
    assert abs(score - 0.965) < 1e-4
    assert factors["scoring_method"] == "heuristic"
    assert factors["is_ml_prediction"] is False
    assert factors["mapped_severity"] == "critical"
    assert factors["formula"] == "0.4*S + 0.3*C + 0.2*E + 0.1*X"


def test_low_exposure_test_file_scores_lower_than_api_route():
    api_score, _ = compute_risk_score(
        "high", "high", "src/api/auth.py", cwe_id="CWE-89"
    )
    test_score, _ = compute_risk_score(
        "high", "high", "tests/test_auth.py", cwe_id="CWE-89"
    )
    assert api_score > test_score


def test_secret_finding_has_elevated_exposure_even_in_test_path():
    _, factors = compute_risk_score(
        "high", "high", "tests/fixtures.py", cwe_id="CWE-798", is_secret=True
    )
    assert factors["exposure_x"] >= 0.75


def test_score_severity_thresholds():
    assert map_score_to_severity(0.90) == "critical"
    assert map_score_to_severity(0.75) == "critical"
    assert map_score_to_severity(0.60) == "high"
    assert map_score_to_severity(0.40) == "medium"
    assert map_score_to_severity(0.20) == "low"


def test_overall_scan_risk_empty_and_peak_weighted():
    assert compute_overall_scan_risk([]) == (0.0, "low")
    score, sev = compute_overall_scan_risk([0.95, 0.2, 0.2, 0.2, 0.2])
    # 0.6*0.95 + 0.4*((0.95+0.8)/5) = 0.57 + 0.14 = 0.71
    assert abs(score - 0.71) < 1e-4
    assert sev == "high"

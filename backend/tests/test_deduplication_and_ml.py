"""Tests for finding deduplication, TF-IDF clustering, and experimental Isolation Forest."""

from app.engines.normalizer import NormalizedFinding
from app.ml.anomaly import detect_metric_anomalies
from app.ml.clustering import cluster_similar_findings, deduplicate_findings


def _make(
    rule_id: str,
    title: str,
    file_path: str,
    line: int,
    analyzer: str,
    cwe: str | None,
    sev: str = "high",
):
    return NormalizedFinding(
        rule_id=rule_id,
        title=title,
        description=f"{title} vulnerability detected",
        file_path=file_path,
        start_line=line,
        end_line=line,
        severity=sev,
        confidence="high",
        analyzer=analyzer,
        cwe_id=cwe,
    ).finalize()


def test_deduplication_merges_overlapping_analyzers():
    f1 = _make(
        "bandit.B602",
        "B602: Subprocess Shell True",
        "app.py",
        42,
        "bandit",
        "CWE-78",
        "high",
    )
    f2 = _make(
        "ruff.S602",
        "S602: subprocess call with shell=True",
        "app.py",
        42,
        "ruff",
        "CWE-78",
        "high",
    )
    f3 = _make(
        "bandit.B301", "B301: Pickle Load", "app.py", 50, "bandit", "CWE-502", "medium"
    )

    deduped, removed = deduplicate_findings([f1, f2, f3])
    assert len(deduped) == 2
    assert removed == 1
    merged = next(f for f in deduped if f.start_line == 42)
    assert merged.duplicate_count == 2
    assert set(merged.merged_analyzers) == {"bandit", "ruff"}


def test_tfidf_clustering_groups_similar_findings():
    f1 = _make(
        "bandit.B608", "SQL Injection formatted query", "a.py", 10, "bandit", "CWE-89"
    )
    f2 = _make(
        "semgrep.sqli", "SQL Injection formatted query", "b.py", 22, "semgrep", "CWE-89"
    )
    f3 = _make(
        "bandit.B324",
        "MD5 weak hash algorithm",
        "c.py",
        5,
        "bandit",
        "CWE-328",
        "medium",
    )

    clusters = cluster_similar_findings([f1, f2, f3], similarity_threshold=0.45)
    assert f1.cluster_id == f2.cluster_id
    assert f3.cluster_id != f1.cluster_id
    assert len(clusters) == 2


def test_isolation_forest_handles_insufficient_data_and_outliers():
    small_metrics = [
        {
            "file_path": "a.py",
            "non_empty_loc": 10,
            "function_count": 1,
            "import_count": 1,
            "complexity_proxy": 1,
            "comment_lines": 1,
        }
    ]
    res_small = detect_metric_anomalies(small_metrics, [])
    assert res_small["status"] == "insufficient_data"
    assert res_small["is_supervised_trained_model"] is False

    metrics = [
        {
            "file_path": f"clean_{i}.py",
            "non_empty_loc": 20,
            "function_count": 2,
            "import_count": 2,
            "complexity_proxy": 2,
            "comment_lines": 3,
        }
        for i in range(6)
    ]
    metrics.append(
        {
            "file_path": "huge_hotspot.py",
            "non_empty_loc": 800,
            "function_count": 45,
            "import_count": 30,
            "complexity_proxy": 90,
            "comment_lines": 2,
        }
    )
    res = detect_metric_anomalies(metrics, [])
    assert res["status"] == "completed"
    assert res["experimental"] is True
    assert res["is_supervised_trained_model"] is False
    assert any(
        item["file_path"] == "huge_hotspot.py" for item in res["anomalous_files"]
    )

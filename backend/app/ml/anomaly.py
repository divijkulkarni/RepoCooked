"""Experimental unsupervised anomaly detection on repository file metrics (Isolation Forest).

IMPORTANT: This module fits an unsupervised IsolationForest on the scanned repository's
own file-level metrics solely as an experimental outlier heuristic. It is NOT a
pre-trained vulnerability classifier and makes NO claims of predictive accuracy.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

from app.engines.normalizer import NormalizedFinding

MIN_FILES_FOR_ISOLATION_FOREST = 5


def detect_metric_anomalies(
    file_metrics: list[dict[str, Any]],
    findings: list[NormalizedFinding],
    contamination: float = 0.15,
) -> dict[str, Any]:
    """Run experimental Isolation Forest outlier detection over per-file static metrics."""
    if len(file_metrics) < MIN_FILES_FOR_ISOLATION_FOREST:
        return {
            "enabled": False,
            "experimental": True,
            "is_supervised_trained_model": False,
            "model": "sklearn.ensemble.IsolationForest (unsupervised, fit per-scan)",
            "status": "insufficient_data",
            "message": (
                f"Requires at least {MIN_FILES_FOR_ISOLATION_FOREST} parsed source files "
                f"(found {len(file_metrics)}). Skipping experimental anomaly detection."
            ),
            "anomalous_files": [],
        }

    findings_per_file = Counter(f.file_path for f in findings)
    features = []
    for fm in file_metrics:
        loc = max(1, int(fm.get("non_empty_loc") or 1))
        fcnt = int(findings_per_file.get(fm["file_path"], 0))
        comment_ratio = float(fm.get("comment_lines") or 0) / loc
        finding_density = fcnt / loc
        features.append(
            [
                float(loc),
                float(fm.get("function_count") or 0),
                float(fm.get("import_count") or 0),
                float(fm.get("complexity_proxy") or 1),
                comment_ratio,
                finding_density,
            ]
        )

    matrix = np.asarray(features, dtype=float)
    clf = IsolationForest(
        n_estimators=100,
        contamination=min(0.4, max(0.05, contamination)),
        random_state=42,
    )
    clf.fit(matrix)
    scores = clf.decision_function(matrix)
    # IsolationForest.predict marks strictly negative decisions as outliers.
    preds = np.where(scores < 0, -1, 1)

    anomalies: list[dict[str, Any]] = []
    centers = np.median(matrix, axis=0)
    scales = np.maximum(np.std(matrix, axis=0), 1e-9)
    labels = (
        "non-empty lines",
        "functions",
        "imports",
        "complexity",
        "comment ratio",
        "finding density",
    )
    for fm, pred, score, row in zip(file_metrics, preds, scores, matrix, strict=True):
        if int(pred) == -1:
            anomalies.append(
                {
                    "file_path": fm["file_path"],
                    "anomaly_score": round(float(-score), 4),
                    "loc": fm.get("non_empty_loc", 0),
                    "complexity_proxy": fm.get("complexity_proxy", 1),
                    "finding_count": int(findings_per_file.get(fm["file_path"], 0)),
                    "note": "Largest deviations from the repository median: "
                    + ", ".join(
                        f"{labels[i]} {row[i]:.3g} vs {centers[i]:.3g}"
                        for i in np.argsort(-np.abs((row - centers) / scales))[:2]
                        if row[i] != centers[i]
                    )
                    + ". Review manually.",
                }
            )
    anomalies.sort(key=lambda x: -x["anomaly_score"])

    return {
        "enabled": True,
        "experimental": True,
        "is_supervised_trained_model": False,
        "model": "sklearn.ensemble.IsolationForest (unsupervised, fit per-scan)",
        "status": "completed",
        "files_analyzed": len(file_metrics),
        "message": (
            f"Identified {len(anomalies)} statistical outlier file(s) out of {len(file_metrics)} "
            "using unsupervised metric profiling (not a trained vulnerability predictor)."
        ),
        "anomalous_files": anomalies[:10],
    }

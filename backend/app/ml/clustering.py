"""TF-IDF & cosine similarity finding deduplication and clustering (scikit-learn)."""

from __future__ import annotations

from collections import Counter
from typing import Any

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from app.engines.normalizer import NormalizedFinding

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _finding_text(f: NormalizedFinding) -> str:
    return " ".join(
        filter(
            None,
            [
                f.title,
                f.rule_id.replace(".", " ").replace("-", " ").replace("_", " "),
                f.cwe_id or "",
                f.category,
                f.description[:300],
            ],
        )
    )


def deduplicate_findings(
    findings: list[NormalizedFinding],
) -> tuple[list[NormalizedFinding], int]:
    """Deduplicate identical/overlapping findings across analyzers on the same file & line.

    Merges analyzer attribution and keeps the highest risk-score / severity record.
    Returns (deduplicated_list, removed_count).
    """
    if not findings:
        return [], 0

    buckets: dict[tuple, list[NormalizedFinding]] = {}
    for f in findings:
        # Group by file, approximate line (exact line or +-0), and CWE (or normalized rule topic)
        topic = (f.cwe_id or f.title.lower().split(":", 1)[-1].strip()[:40]).lower()
        if f.category == "dependency" or f.is_secret or not f.cwe_id:
            topic = (f.rule_id, f.title)
        key = (f.file_path, f.start_line, f.category, f.is_secret, topic)
        buckets.setdefault(key, []).append(f)

    deduped: list[NormalizedFinding] = []
    removed = 0
    for group in buckets.values():
        if len(group) == 1:
            item = group[0]
            item.duplicate_count = 1
            if not item.merged_analyzers:
                item.merged_analyzers = [item.analyzer]
            deduped.append(item)
            continue

        # Sort strongest finding first
        group.sort(
            key=lambda x: (
                _SEVERITY_RANK.get(x.severity, 0),
                x.risk_score,
                len(x.description),
            ),
            reverse=True,
        )
        winner = group[0]
        analyzers = sorted(
            {a for item in group for a in (item.merged_analyzers or [item.analyzer])}
        )
        winner.merged_analyzers = analyzers
        winner.duplicate_count = len(group)
        if not winner.cwe_id:
            winner.cwe_id = next((item.cwe_id for item in group if item.cwe_id), None)
        deduped.append(winner)
        removed += len(group) - 1

    deduped.sort(
        key=lambda x: (
            -x.risk_score,
            -_SEVERITY_RANK.get(x.severity, 0),
            x.file_path,
            x.start_line,
        )
    )
    return deduped, removed


def cluster_similar_findings(
    findings: list[NormalizedFinding],
    similarity_threshold: float = 0.45,
) -> list[dict[str, Any]]:
    """Group similar findings using scikit-learn TF-IDF vectorization + cosine similarity.

    Modifies finding.cluster_id in place and returns structured cluster summaries.
    """
    if not findings:
        return []

    if len(findings) == 1:
        findings[0].cluster_id = 0
        return [
            {
                "cluster_id": 0,
                "label": findings[0].title[:80],
                "count": 1,
                "max_severity": findings[0].severity,
                "files": [findings[0].file_path],
                "analyzers": sorted(
                    set(findings[0].merged_analyzers or [findings[0].analyzer])
                ),
                "finding_fingerprints": [findings[0].fingerprint],
            }
        ]

    corpus = [_finding_text(f) for f in findings]
    try:
        vectorizer = TfidfVectorizer(
            stop_words="english", ngram_range=(1, 2), max_features=1000
        )
        tfidf = vectorizer.fit_transform(corpus)
        # Preserve document frequencies, then compare each distinct text once.
        representatives = {}
        indices = []
        for row, text in enumerate(corpus):
            # Zero vectors have no positive similarity, even to one another.
            key = text if tfidf.indptr[row] != tfidf.indptr[row + 1] else row
            indices.append(representatives.setdefault(key, row))
    except ValueError:
        # Fallback if all documents contain only stopwords/empty tokens
        for idx, f in enumerate(findings):
            f.cluster_id = idx
        return []

    # Connected components above similarity_threshold (deterministic greedy union-find)
    n = len(findings)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for row, rep in enumerate(indices):
        union(rep, row)
    rows = list(representatives.values())
    unique = tfidf[rows]
    # Bound temporary dense output even when every document is different.
    block = max(1, min(128, 500_000 // len(rows)))
    for start in range(0, len(rows), block):
        sims = cosine_similarity(unique[start : start + block], unique[start:])
        for offset, scores in enumerate(sims):
            i = start + offset
            for j in np.flatnonzero(scores[offset + 1 :] >= similarity_threshold):
                union(rows[i], rows[i + 1 + int(j)])

    groups: dict[int, list[NormalizedFinding]] = {}
    for idx, f in enumerate(findings):
        groups.setdefault(find(idx), []).append(f)

    # Order clusters by size desc, then highest risk score desc
    ordered_groups = sorted(
        groups.values(),
        key=lambda grp: (-len(grp), -max(x.risk_score for x in grp)),
    )

    cluster_summaries: list[dict[str, Any]] = []
    for cid, grp in enumerate(ordered_groups):
        for f in grp:
            f.cluster_id = cid
        cwe_counts = Counter(f.cwe_id for f in grp if f.cwe_id)
        top_title = Counter(f.title.split(":", 1)[-1].strip() for f in grp).most_common(
            1
        )[0][0]
        label = (
            f"{cwe_counts.most_common(1)[0][0]} — {top_title}"
            if cwe_counts
            else top_title
        )
        max_sev = max(grp, key=lambda x: _SEVERITY_RANK.get(x.severity, 0)).severity
        cluster_summaries.append(
            {
                "cluster_id": cid,
                "label": label[:100],
                "count": len(grp),
                "max_severity": max_sev,
                "files": sorted({f.file_path for f in grp})[:20],
                "analyzers": sorted(
                    {a for f in grp for a in (f.merged_analyzers or [f.analyzer])}
                ),
                "avg_risk_score": round(sum(f.risk_score for f in grp) / len(grp), 3),
                "finding_fingerprints": [f.fingerprint for f in grp],
            }
        )

    return cluster_summaries

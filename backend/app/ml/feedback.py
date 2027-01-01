"""Fit on bounded, account-local triage history. Never change severity or risk."""

from functools import lru_cache

from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sqlalchemy import select

from app.ml.interfaces import (
    FalsePositiveClassifier,
    FeedbackRiskPrioritizer,
    LearningToRankModel,
)
from app.models.entities import Finding, Repository, Scan, Triage

FIELDS = ("rule_id", "analyzer", "confidence", "category", "severity")


def features(item):
    return {key: item[key] for key in FIELDS}


class FeedbackModel(
    FalsePositiveClassifier, FeedbackRiskPrioritizer, LearningToRankModel
):
    def __init__(self, rows):
        self.count = len(rows)
        positives = sum(label for _, label in rows.values())
        self.is_trained = (
            self.count >= 20 and min(positives, self.count - positives) >= 5
        )
        if self.is_trained:
            self.model = make_pipeline(
                DictVectorizer(), LogisticRegression(max_iter=300)
            )
            inputs, labels = zip(*rows.values(), strict=True)
            self.model.fit(inputs, labels)

    def predict_false_positive_prob(self, finding):
        if self.is_trained:
            return float(self.model.predict_proba([features(finding)])[0, 0])

    def score(self, finding, repo_context):
        if self.is_trained:
            return 0.75 * finding["risk_score"] + 0.25 * (
                1 - self.predict_false_positive_prob(finding)
            )

    def rank(self, findings):
        if not self.is_trained or not findings:
            return findings
        probs = self.model.predict_proba([features(f) for f in findings])[:, 1]
        for f, p in zip(findings, probs, strict=True):
            f["priority"] = round(0.75 * f["risk_score"] + 0.25 * float(p), 4)
        return sorted(findings, key=lambda f: f["priority"], reverse=True)


@lru_cache(maxsize=4)
def _fit(owner, history):
    # Every label and feature participates in the cache key. No source or snippets.
    rows = {}
    for repo, fp, *values, label in history:
        rows.setdefault((repo, fp), (dict(zip(FIELDS, values, strict=True)), label))
    return FeedbackModel(rows)


def load_model(db, owner):
    history = db.execute(
        select(
            Scan.repository_id,
            Finding.fingerprint,
            *[getattr(Finding, k) for k in FIELDS],
            Triage.actionable,
        )
        .select_from(Triage)
        .join(Finding, Triage.finding_id == Finding.id)
        .join(Scan, Finding.scan_id == Scan.id)
        .join(Repository, Scan.repository_id == Repository.id)
        .where(Repository.account_id == owner)
        .order_by(Triage.updated_at.desc(), Triage.finding_id.desc())
        .limit(2000)
    )
    return _fit(owner, tuple(tuple(row) for row in history))

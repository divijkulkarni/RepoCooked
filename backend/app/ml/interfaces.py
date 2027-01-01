"""Feedback ranking interfaces."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class FalsePositiveClassifier(ABC):
    """supervised classifier predicting false-positive likelihood from labeled triage feedback."""

    is_trained: bool = False

    @abstractmethod
    def predict_false_positive_prob(self, finding: dict[str, Any]) -> float | None:
        """Return probability in [0, 1] or None when model is untrained."""


class FeedbackRiskPrioritizer(ABC):
    """model re-weighting heuristic risk factors using organization remediation feedback."""

    is_trained: bool = False

    @abstractmethod
    def score(
        self, finding: dict[str, Any], repo_context: dict[str, Any]
    ) -> float | None:
        """Return blended priority score or None when untrained."""


class LearningToRankModel(ABC):
    """learning-to-rank model ordering findings by developer actionability."""

    is_trained: bool = False

    @abstractmethod
    def rank(self, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Return ranked findings list."""

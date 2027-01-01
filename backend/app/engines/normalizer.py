"""Shared normalized finding schema and helpers for all static analyzer adapters."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from app.core.security import mask_secret_value, redact_secrets
from app.engines.risk_scorer import compute_risk_score


def normalize_severity(raw: str | None) -> str:
    """Normalize heterogeneous analyzer severity strings to critical|high|medium|low."""
    val = (raw or "medium").strip().lower()
    if val in {"critical", "blocker", "fatal"}:
        return "critical"
    if val in {"high", "error", "severe", "major"}:
        return "high"
    if val in {"medium", "moderate", "warning", "warn", "med"}:
        return "medium"
    if val in {"low", "info", "informational", "note", "minor", "style", "hint"}:
        return "low"
    return "medium"


def normalize_confidence(raw: str | None) -> str:
    """Normalize analyzer confidence strings to high|medium|low."""
    val = (raw or "medium").strip().lower()
    if val in {"high", "certain", "exact"}:
        return "high"
    if val in {"low", "weak", "tentative"}:
        return "low"
    return "medium"


def normalize_relative_path(raw_path: str, repo_root: str) -> str:
    """Convert analyzer-emitted absolute/Windows paths into clean POSIX repo-relative paths."""
    cleaned = (raw_path or "").replace("\\", "/")
    root_clean = repo_root.replace("\\", "/").rstrip("/")
    if root_clean and cleaned.lower().startswith(root_clean.lower() + "/"):
        cleaned = cleaned[len(root_clean) + 1 :]
    elif root_clean and cleaned.lower() == root_clean.lower():
        cleaned = "."
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned or "unknown"


def compute_finding_fingerprint(
    rule_id: str, file_path: str, start_line: int, title: str
) -> str:
    """Compute a deterministic fingerprint for deduplication across scans/analyzers."""
    basis = f"{rule_id.lower().strip()}|{file_path.lower().strip()}|{max(1, int(start_line))}|{title.lower().strip()}"
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:32]


@dataclass
class NormalizedFinding:
    """Single canonical finding structure produced by every analyzer adapter."""

    rule_id: str
    title: str
    description: str
    file_path: str
    start_line: int
    end_line: int
    severity: str
    confidence: str
    analyzer: str
    evidence: str = ""
    cwe_id: str | None = None
    owasp_category: str | None = None
    remediation: str = ""
    category: str = "security"  # security | secret | dependency | quality
    is_secret: bool = False
    code_snippet: str = ""
    context_info: dict[str, Any] = field(default_factory=dict)
    risk_score: float = 0.0
    risk_factors: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""
    cluster_id: int | None = None
    duplicate_count: int = 1
    merged_analyzers: list[str] = field(default_factory=list)

    def finalize(self, raw_secret_to_mask: str | None = None) -> NormalizedFinding:
        """Apply normalization, secret redaction, fingerprinting, and heuristic risk scoring."""
        self.severity = normalize_severity(self.severity)
        self.confidence = normalize_confidence(self.confidence)
        self.start_line = max(1, int(self.start_line or 1))
        self.end_line = max(self.start_line, int(self.end_line or self.start_line))

        # Redact any raw secrets immediately before storage/display/AI
        if raw_secret_to_mask:
            masked = mask_secret_value(raw_secret_to_mask)
            self.evidence = self.evidence.replace(raw_secret_to_mask, masked)
            self.code_snippet = self.code_snippet.replace(raw_secret_to_mask, masked)
            self.description = self.description.replace(raw_secret_to_mask, masked)

        if self.is_secret:
            self.title = f"Potential exposed credential ({self.rule_id})"
            self.description = "Review the credential match locally. The original analyzer message was withheld."
            self.evidence = "[REDACTED] Credential match"
            self.code_snippet = ""
            self.remediation = "Revoke or rotate the credential, check its access history and use a secret store."
        self.remediation = redact_secrets(self.remediation)[:2500]
        self.rule_id = redact_secrets(self.rule_id)[:200]
        self.evidence = redact_secrets(self.evidence)[:2000]
        self.code_snippet = redact_secrets(self.code_snippet)[:4000]
        self.description = redact_secrets(self.description)[:2500]
        self.title = redact_secrets(self.title)[:295]

        self.fingerprint = compute_finding_fingerprint(
            self.rule_id, self.file_path, self.start_line, self.title
        )
        score, factors = compute_risk_score(
            severity=self.severity,
            confidence=self.confidence,
            file_path=self.file_path,
            cwe_id=self.cwe_id,
            title=self.title,
            description=self.description,
            category=self.category,
            is_secret=self.is_secret,
        )
        self.risk_score = score
        self.risk_factors = factors
        if not self.merged_analyzers:
            self.merged_analyzers = [self.analyzer]
        return self

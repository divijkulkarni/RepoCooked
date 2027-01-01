"""Strict Pydantic schemas for API requests, responses, risk scores, and AI reasoning."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SeverityLevel = Literal["critical", "high", "medium", "low"]
ConfidenceLevel = Literal["high", "medium", "low"]


class RiskFactorsSchema(BaseModel):
    """Explainable heuristic risk formula: Risk = 0.4S + 0.3C + 0.2E + 0.1X."""

    formula: str = "0.4*S + 0.3*C + 0.2*E + 0.1*X"
    scoring_method: Literal["heuristic"] = "heuristic"
    is_ml_prediction: Literal[False] = False
    severity_s: float = Field(ge=0.0, le=1.0)
    confidence_c: float = Field(ge=0.0, le=1.0)
    exploitability_e: float = Field(ge=0.0, le=1.0)
    exposure_x: float = Field(ge=0.0, le=1.0)
    raw_score: float = Field(ge=0.0, le=1.0)
    mapped_severity: SeverityLevel
    exploitability_reason: str = ""
    exposure_reason: str = ""


class AIExplanationSchema(BaseModel):
    """Structured AI assessment validated strictly via Pydantic."""

    summary: str = Field(min_length=1, max_length=600)
    technical_explanation: str = Field(min_length=1, max_length=2500)
    potential_impact: str = Field(min_length=1, max_length=1200)
    confidence: ConfidenceLevel
    evidence_assessment: str = Field(min_length=1, max_length=1200)
    remediation_recommendation: str = Field(min_length=1, max_length=2000)
    suggested_code_fix: str | None = Field(default=None, max_length=3000)
    false_positive_risk: ConfidenceLevel
    provider: str = "deterministic-fallback"
    is_ai_generated: bool = False
    generated_at: str | None = None
    warnings: list[str] = Field(default_factory=list)


class AILLMOutputSchema(BaseModel):
    """Strict schema expected directly from the external LLM JSON response."""

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=1, max_length=600)
    technical_explanation: str = Field(min_length=1, max_length=2500)
    potential_impact: str = Field(min_length=1, max_length=1200)
    confidence: ConfidenceLevel
    evidence_assessment: str = Field(min_length=1, max_length=1200)
    remediation_recommendation: str = Field(min_length=1, max_length=2000)
    suggested_code_fix: str | None = Field(default=None, max_length=3000)
    false_positive_risk: ConfidenceLevel


class AnalyzerStatusSchema(BaseModel):
    """Execution status reported honestly for each static analyzer adapter."""

    name: str
    display_name: str
    target_languages: list[str] = Field(default_factory=list)
    status: Literal[
        "completed",
        "partial",
        "unavailable",
        "failed",
        "timeout",
        "skipped",
        "not_applicable",
    ]
    version: str | None = None
    findings_count: int = 0
    duration_seconds: float = 0.0
    message: str = ""
    diagnostics: dict[str, Any] = Field(default_factory=dict)


class CreateRepoRequest(BaseModel):
    url: str = Field(
        min_length=1, max_length=512, description="Public HTTPS GitHub repository URL"
    )
    default_branch: str | None = Field(default=None, max_length=120)


class CreateScanRequest(BaseModel):
    profile: Literal["standard", "quantum", "comprehensive"] = "standard"
    check_lock_advisories: bool = False
    scan_mode: Literal["auto", "full", "verify"] = "auto"
    github_app: bool = False
    pull_request: int | None = Field(default=None, ge=1, le=2147483647)
    repository_id: str | None = None
    url: str | None = Field(default=None, max_length=512)
    sample_name: str | None = Field(default=None, max_length=120)
    branch: str | None = Field(default=None, max_length=120)
    enable_ai: bool = False
    selected_analyzers: list[str] | None = Field(default=None, max_length=20)


class RepositoryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    owner: str
    url: str
    default_branch: str
    source_type: str
    languages: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    last_scan_at: datetime | None = None
    latest_scan_id: str | None = None
    latest_scan_status: str | None = None
    latest_risk_score: float | None = None
    latest_total_findings: int | None = None


class ScanSummaryResponse(BaseModel):
    profile: str = "standard"
    model_config = ConfigDict(from_attributes=True)

    id: str
    repository_id: str
    repository_name: str
    repository_owner: str
    repository_url: str
    status: str
    progress_stage: str
    progress_percent: int
    branch: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime
    duration_seconds: float | None = None
    overall_risk_score: float | None
    overall_severity: str | None
    total_findings: int
    files_scanned: int
    severity_counts: dict[str, int] = Field(default_factory=dict)
    detected_languages: dict[str, Any] = Field(default_factory=dict)
    error_message: str | None = None


class ScanDetailResponse(ScanSummaryResponse):
    commit_sha: str | None = None
    total_bytes: int = 0
    analyzer_statuses: list[AnalyzerStatusSchema] = Field(default_factory=list)
    intelligence_summary: dict[str, Any] = Field(default_factory=dict)
    ml_summary: dict[str, Any] = Field(default_factory=dict)


class FindingResponse(BaseModel):
    suppression_reason: str | None = None
    actionable: bool | None = None
    pull_request: int | None = None
    priority: float | None = None
    model_config = ConfigDict(from_attributes=True)

    id: str
    scan_id: str
    fingerprint: str
    rule_id: str
    title: str
    description: str
    category: str
    severity: str
    confidence: str
    file_path: str
    start_line: int
    end_line: int
    analyzer: str
    cwe_id: str | None = None
    owasp_category: str | None = None
    evidence: str
    code_snippet: str
    context_info: dict[str, Any] = Field(default_factory=dict)
    is_secret: bool
    risk_score: float
    risk_factors: dict[str, Any] = Field(default_factory=dict)
    cluster_id: int | None = None
    duplicate_count: int
    merged_analyzers: list[str] = Field(default_factory=list)
    ai_explanation: dict[str, Any] | None = None
    remediation: str
    source_type: str = "static_analyzer"
    created_at: datetime


class FindingListResponse(BaseModel):
    feedback_count: int = 0
    feedback_active: bool = False
    scan_id: str
    total: int
    filtered_total: int
    severity_counts: dict[str, int] = Field(default_factory=dict)
    analyzer_counts: dict[str, int] = Field(default_factory=dict)
    clusters: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[FindingResponse] = Field(default_factory=list)


class DashboardSummaryResponse(BaseModel):
    total_repositories: int
    total_scans: int
    completed_scans: int
    total_findings: int
    critical_findings: int
    high_findings: int
    average_risk_score: float
    severity_distribution: dict[str, int]
    language_distribution: list[dict[str, Any]]
    repository_health: list[dict[str, Any]]
    recent_scans: list[ScanSummaryResponse]


class SampleRepoResponse(BaseModel):
    name: str
    description: str
    languages: list[str]
    file_count: int


class SettingsStatusResponse(BaseModel):
    offline_runner: bool = False
    benchmark: dict[str, Any] | None = None
    app_name: str
    app_env: str
    database_dialect: str
    ai_provider_configured: str
    ai_key_present: bool
    effective_ai_provider: str
    ai_max_auto_explain: int
    github_token_present: bool
    allow_local_samples: bool
    limits: dict[str, int]
    analyzers: list[dict[str, Any]]
    usage: dict[str, int]
    privacy_policy: dict[str, Any]
    github_app_enabled: bool = False


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    database: str
    ai_provider: str
    analyzers_available: dict[str, bool]
    version: str = "0.6.1"

"""Database entities: Repository, Scan, and Finding."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base, JSONBType


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class Repository(Base):
    """Tracked GitHub repository (or allowlisted local demo sample)."""

    __tablename__ = "repositories"
    __table_args__ = (
        UniqueConstraint("account_id", "url", name="uq_repository_account_url"),
    )
    account_id: Mapped[str] = mapped_column(
        String(80), default="local", server_default="local", index=True
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    owner: Mapped[str] = mapped_column(String(100), nullable=False)
    url: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    default_branch: Mapped[str] = mapped_column(
        String(120), default="main", nullable=False
    )
    source_type: Mapped[str] = mapped_column(
        String(32), default="github", nullable=False
    )
    languages: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )
    last_scan_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    scans: Mapped[list[Scan]] = relationship(
        "Scan",
        back_populates="repository",
        cascade="all, delete-orphan",
        order_by="desc(Scan.created_at)",
    )


class Scan(Base):
    """Execution record for a single repository analysis run."""

    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    repository_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("repositories.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    status: Mapped[str] = mapped_column(
        String(32), default="queued", nullable=False, index=True
    )
    progress_stage: Mapped[str] = mapped_column(
        String(120), default="queued", nullable=False
    )
    progress_percent: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    branch: Mapped[str | None] = mapped_column(String(120), nullable=True)
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )
    duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)

    overall_risk_score: Mapped[float] = mapped_column(
        Float, default=0.0, nullable=False
    )
    overall_severity: Mapped[str] = mapped_column(
        String(16), default="low", nullable=False
    )
    total_findings: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    files_scanned: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    severity_counts: Mapped[dict] = mapped_column(
        JSONBType, default=dict, nullable=False
    )
    detected_languages: Mapped[dict] = mapped_column(
        JSONBType, default=dict, nullable=False
    )
    analyzer_statuses: Mapped[list] = mapped_column(
        JSONBType, default=list, nullable=False
    )
    intelligence_summary: Mapped[dict] = mapped_column(
        JSONBType, default=dict, nullable=False
    )
    ml_summary: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    job_options: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)

    repository: Mapped[Repository] = relationship("Repository", back_populates="scans")
    findings: Mapped[list[Finding]] = relationship(
        "Finding",
        back_populates="scan",
        cascade="all, delete-orphan",
        order_by="desc(Finding.risk_score)",
    )


class Finding(Base):
    """Normalized finding emitted by a real static analyzer."""

    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_scan_severity", "scan_id", "severity"),
        Index("ix_findings_scan_analyzer", "scan_id", "analyzer"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    scan_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(200), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    category: Mapped[str] = mapped_column(
        String(64), default="security", nullable=False
    )

    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    end_line: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    analyzer: Mapped[str] = mapped_column(String(64), nullable=False)
    cwe_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    owasp_category: Mapped[str | None] = mapped_column(String(120), nullable=True)

    # Evidence & snippet are always secret-redacted before persistence.
    evidence: Mapped[str] = mapped_column(Text, default="", nullable=False)
    code_snippet: Mapped[str] = mapped_column(Text, default="", nullable=False)
    context_info: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)
    is_secret: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # Explainable heuristic risk scoring (NOT an ML prediction)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    risk_factors: Mapped[dict] = mapped_column(JSONBType, default=dict, nullable=False)

    # Deduplication & TF-IDF similarity clustering metadata
    cluster_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duplicate_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    merged_analyzers: Mapped[list] = mapped_column(
        JSONBType, default=list, nullable=False
    )

    # Optional structured AI assessment (clearly separated from scanner finding data)
    ai_explanation: Mapped[dict | None] = mapped_column(JSONBType, nullable=True)
    remediation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    source_type: Mapped[str] = mapped_column(
        String(32), default="static_analyzer", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )

    scan: Mapped[Scan] = relationship("Scan", back_populates="findings")


class AuthRecord(Base):
    """Only a digest of the browser token is persisted."""

    __tablename__ = "auth_records"
    digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    subject: Mapped[str] = mapped_column(String(80), nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)


class Triage(Base):
    __tablename__ = "triage"
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True
    )
    reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    actionable: Mapped[bool] = mapped_column(Boolean, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now
    )

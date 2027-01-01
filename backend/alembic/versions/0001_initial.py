"""Initial schema: repositories, scans, and findings."""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0001_initial"
down_revision: str | None = None
branch_labels: tuple[str, ...] | None = None
depends_on: str | None = None

jsonb_type = sa.JSON().with_variant(
    postgresql.JSONB(astext_type=sa.Text()), "postgresql"
)


def upgrade() -> None:
    op.create_table(
        "repositories",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("owner", sa.String(length=100), nullable=False),
        sa.Column("url", sa.String(length=512), nullable=False),
        sa.Column("default_branch", sa.String(length=120), nullable=False),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("languages", jsonb_type, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_scan_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("url"),
    )
    op.create_index("ix_repositories_url", "repositories", ["url"], unique=True)

    op.create_table(
        "scans",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("repository_id", sa.String(length=36), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("progress_stage", sa.String(length=120), nullable=False),
        sa.Column("progress_percent", sa.Integer(), nullable=False),
        sa.Column("branch", sa.String(length=120), nullable=True),
        sa.Column("commit_sha", sa.String(length=64), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("duration_seconds", sa.Float(), nullable=True),
        sa.Column("overall_risk_score", sa.Float(), nullable=False),
        sa.Column("overall_severity", sa.String(length=16), nullable=False),
        sa.Column("total_findings", sa.Integer(), nullable=False),
        sa.Column("files_scanned", sa.Integer(), nullable=False),
        sa.Column("total_bytes", sa.Integer(), nullable=False),
        sa.Column("severity_counts", jsonb_type, nullable=False),
        sa.Column("detected_languages", jsonb_type, nullable=False),
        sa.Column("analyzer_statuses", jsonb_type, nullable=False),
        sa.Column("intelligence_summary", jsonb_type, nullable=False),
        sa.Column("ml_summary", jsonb_type, nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(
            ["repository_id"], ["repositories.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scans_repository_id", "scans", ["repository_id"], unique=False)
    op.create_index("ix_scans_status", "scans", ["status"], unique=False)
    op.create_index("ix_scans_created_at", "scans", ["created_at"], unique=False)

    op.create_table(
        "findings",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=200), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.String(length=16), nullable=False),
        sa.Column("file_path", sa.String(length=512), nullable=False),
        sa.Column("start_line", sa.Integer(), nullable=False),
        sa.Column("end_line", sa.Integer(), nullable=False),
        sa.Column("analyzer", sa.String(length=64), nullable=False),
        sa.Column("cwe_id", sa.String(length=64), nullable=True),
        sa.Column("owasp_category", sa.String(length=120), nullable=True),
        sa.Column("evidence", sa.Text(), nullable=False),
        sa.Column("code_snippet", sa.Text(), nullable=False),
        sa.Column("context_info", jsonb_type, nullable=False),
        sa.Column("is_secret", sa.Boolean(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("risk_factors", jsonb_type, nullable=False),
        sa.Column("cluster_id", sa.Integer(), nullable=True),
        sa.Column("duplicate_count", sa.Integer(), nullable=False),
        sa.Column("merged_analyzers", jsonb_type, nullable=False),
        sa.Column("ai_explanation", jsonb_type, nullable=True),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_findings_scan_id", "findings", ["scan_id"], unique=False)
    op.create_index(
        "ix_findings_fingerprint", "findings", ["fingerprint"], unique=False
    )
    op.create_index(
        "ix_findings_scan_severity", "findings", ["scan_id", "severity"], unique=False
    )
    op.create_index(
        "ix_findings_scan_analyzer", "findings", ["scan_id", "analyzer"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_findings_scan_analyzer", table_name="findings")
    op.drop_index("ix_findings_scan_severity", table_name="findings")
    op.drop_index("ix_findings_fingerprint", table_name="findings")
    op.drop_index("ix_findings_scan_id", table_name="findings")
    op.drop_table("findings")

    op.drop_index("ix_scans_created_at", table_name="scans")
    op.drop_index("ix_scans_status", table_name="scans")
    op.drop_index("ix_scans_repository_id", table_name="scans")
    op.drop_table("scans")

    op.drop_index("ix_repositories_url", table_name="repositories")
    op.drop_table("repositories")

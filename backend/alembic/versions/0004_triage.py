"""Account-scoped finding feedback via finding ownership."""

import sqlalchemy as sa

from alembic import op

revision = "0004_triage"
down_revision = "0003_auth_records"
branch_labels = depends_on = None


def upgrade():
    op.create_table(
        "triage",
        sa.Column(
            "finding_id",
            sa.String(36),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("actionable", sa.Boolean(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade():
    op.drop_table("triage")

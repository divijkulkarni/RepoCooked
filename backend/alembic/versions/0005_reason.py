"""Keep a reason for reviewer decisions."""

import sqlalchemy as sa

from alembic import op

revision = "0005_reason"
down_revision = "0004_triage"
branch_labels = None
depends_on = None


def upgrade():
    if "reason" not in {
        c["name"] for c in sa.inspect(op.get_bind()).get_columns("triage")
    }:
        op.add_column("triage", sa.Column("reason", sa.String(500), nullable=True))


def downgrade():
    op.drop_column("triage", "reason")

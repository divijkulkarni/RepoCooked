"""Revocable sessions and one-use OAuth state."""

import sqlalchemy as sa

from alembic import op

revision = "0003_auth_records"
down_revision = "0002_production"
branch_labels = depends_on = None


def upgrade():
    op.create_table(
        "auth_records",
        sa.Column("digest", sa.String(64), primary_key=True),
        sa.Column("subject", sa.String(80), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
    )
    op.create_index("ix_auth_records_expires_at", "auth_records", ["expires_at"])


def downgrade():
    op.drop_table("auth_records")

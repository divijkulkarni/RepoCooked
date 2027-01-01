"""Account ownership and durable scan options."""

import sqlalchemy as sa

from alembic import op

revision = "0002_production"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("repositories") as b:
        b.add_column(
            sa.Column(
                "account_id", sa.String(80), nullable=False, server_default="local"
            )
        )
        b.drop_index("ix_repositories_url")
        # PostgreSQL names the original unnamed constraint repositories_url_key.
        if op.get_bind().dialect.name == "postgresql":
            b.drop_constraint("repositories_url_key", type_="unique")
        b.create_index("ix_repositories_url", ["url"])
        b.create_index("ix_repositories_account_id", ["account_id"])
        b.create_unique_constraint("uq_repository_account_url", ["account_id", "url"])
    op.add_column(
        "scans",
        sa.Column("job_options", sa.JSON(), nullable=False, server_default="{}"),
    )


def downgrade():
    raise RuntimeError("Restore a backup instead; downgrade could merge account data.")

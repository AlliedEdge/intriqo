"""Persist identity token revocation generation.

Revision ID: 0011
Revises: 0010
"""

import sqlalchemy as sa

from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "users", sa.Column("auth_version", sa.Integer(), nullable=False, server_default="0")
    )
    op.create_check_constraint("users_auth_version_nonnegative", "users", "auth_version >= 0")


def downgrade():
    # Removing a used revocation generation could revive previously revoked tokens.
    if (
        op.get_bind()
        .execute(sa.text("SELECT EXISTS(SELECT 1 FROM users WHERE auth_version <> 0)"))
        .scalar()
    ):
        raise RuntimeError("Cannot remove used identity revocation state")
    op.drop_constraint("users_auth_version_nonnegative", "users", type_="check")
    op.drop_column("users", "auth_version")

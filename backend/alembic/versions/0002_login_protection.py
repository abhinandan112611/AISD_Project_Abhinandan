"""Login protection: login outcomes, security blocks, CAPTCHA challenges.

Existing login_events rows are kept; their outcome is filled in from
the existing `success` column.

Revision ID: 0002_login_protection
Revises: 0001_baseline
Create Date: 2026-12-17
"""
from alembic import op
import sqlalchemy as sa


revision = "0002_login_protection"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # login_events: outcome + block_reason (backfill, then NOT NULL)
    op.add_column(
        "login_events", sa.Column("outcome", sa.String(20), nullable=True)
    )
    op.add_column(
        "login_events", sa.Column("block_reason", sa.String(50), nullable=True)
    )
    op.execute(
        "UPDATE login_events "
        "SET outcome = CASE WHEN success THEN 'success' ELSE 'failed' END "
        "WHERE outcome IS NULL"
    )
    op.alter_column("login_events", "outcome", nullable=False)
    op.create_index("ix_login_events_outcome", "login_events", ["outcome"])

    # security_blocks
    op.create_table(
        "security_blocks",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("block_type", sa.String(20), nullable=False),
        sa.Column("value", sa.String(100), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("source", sa.String(20), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("unblocked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "unblocked_by", sa.Integer(), sa.ForeignKey("users.id"), nullable=True
        ),
        sa.Column(
            "created_by", sa.Integer(), sa.ForeignKey("users.id"), nullable=True
        ),
    )
    op.create_index("ix_security_blocks_id", "security_blocks", ["id"])
    op.create_index(
        "ix_security_blocks_type_value", "security_blocks", ["block_type", "value"]
    )

    # captcha_challenges
    op.create_table(
        "captcha_challenges",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("answer_hash", sa.String(64), nullable=False),
        sa.Column("client_ip", sa.String(45), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("captcha_challenges")
    op.drop_index("ix_security_blocks_type_value", table_name="security_blocks")
    op.drop_index("ix_security_blocks_id", table_name="security_blocks")
    op.drop_table("security_blocks")
    op.drop_index("ix_login_events_outcome", table_name="login_events")
    op.drop_column("login_events", "block_reason")
    op.drop_column("login_events", "outcome")

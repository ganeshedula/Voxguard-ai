"""Add durable Redis Stream event de-duplication.

Revision ID: 0002_processed_stream_events
Revises: 0001_initial_schema
"""

import sqlalchemy as sa
from alembic import op

revision = "0002_processed_stream_events"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "processed_stream_events",
        sa.Column("stream_message_id", sa.String(length=64), primary_key=True),
        sa.Column(
            "audit_job_id",
            sa.Uuid(),
            sa.ForeignKey("audit_jobs.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "processed_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )


def downgrade() -> None:
    op.drop_table("processed_stream_events")

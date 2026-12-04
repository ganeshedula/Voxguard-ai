"""Add users/RBAC, safety engine audit/violation metadata, review workflow, and outbox retry fields.

Revision ID: 0003_safety_engine_auth_and_outbox
Revises: 0002_processed_stream_events
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003_safety_engine_auth_and_outbox"
down_revision = "0002_processed_stream_events"
branch_labels = None
depends_on = None


def _table_exists(inspector: sa.Inspector, table_name: str) -> bool:
    return table_name in inspector.get_table_names()


def _column_names(inspector: sa.Inspector, table_name: str) -> set[str]:
    return {col["name"] for col in inspector.get_columns(table_name)}


def _index_names(inspector: sa.Inspector, table_name: str) -> set[str]:
    return {idx["name"] for idx in inspector.get_indexes(table_name) if idx.get("name")}


def _fk_names(inspector: sa.Inspector, table_name: str) -> set[str]:
    return {fk["name"] for fk in inspector.get_foreign_keys(table_name) if fk.get("name")}


def _add_column_if_missing(
    inspector: sa.Inspector, table_name: str, column: sa.Column
) -> None:
    if column.name not in _column_names(inspector, table_name):
        op.add_column(table_name, column)


def _create_index_if_missing(
    inspector: sa.Inspector,
    index_name: str,
    table_name: str,
    columns: list[str],
    *,
    unique: bool = False,
) -> None:
    if index_name not in _index_names(inspector, table_name):
        op.create_index(index_name, table_name, columns, unique=unique)


def _drop_index_if_exists(
    inspector: sa.Inspector, index_name: str, table_name: str
) -> None:
    if index_name in _index_names(inspector, table_name):
        op.drop_index(index_name, table_name=table_name)


def _drop_column_if_exists(
    inspector: sa.Inspector, table_name: str, column_name: str
) -> None:
    if column_name in _column_names(inspector, table_name):
        op.drop_column(table_name, column_name)


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if _table_exists(inspector, "alembic_version"):
        version_col = next(
            (
                col
                for col in inspector.get_columns("alembic_version")
                if col["name"] == "version_num"
            ),
            None,
        )
        col_len = getattr(version_col["type"], "length", None) if version_col else None
        if col_len is not None and col_len < 64:
            op.alter_column(
                "alembic_version",
                "version_num",
                existing_type=sa.String(length=col_len),
                type_=sa.String(length=64),
                existing_nullable=False,
            )

    # 1. users table
    if not _table_exists(inspector, "users"):
        op.create_table(
            "users",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("username", sa.String(length=64), nullable=False),
            sa.Column("password_hash", sa.String(length=256), nullable=False),
            sa.Column(
                "role",
                sa.Enum("ADMIN", "REVIEWER", "OPERATOR", "VIEWER", name="role", native_enum=False),
                nullable=False,
            ),
            sa.Column("is_active", sa.Boolean(), server_default=sa.true(), nullable=False),
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                server_default=sa.func.now(),
                nullable=False,
            ),
            sa.Column(
                "updated_at",
                sa.DateTime(timezone=True),
                server_default=sa.func.now(),
                nullable=False,
            ),
        )
        inspector = sa.inspect(bind)
    _create_index_if_missing(inspector, "ix_users_username", "users", ["username"], unique=True)

    # 2. audit_results extensions
    if _table_exists(inspector, "audit_results"):
        _add_column_if_missing(
            inspector,
            "audit_results",
            sa.Column(
                "policy_snapshot",
                postgresql.JSONB(),
                server_default=sa.text("'{}'::jsonb"),
                nullable=False,
            ),
        )
        _add_column_if_missing(
            inspector,
            "audit_results",
            sa.Column(
                "deterministic_summary",
                postgresql.JSONB(),
                server_default=sa.text("'{}'::jsonb"),
                nullable=False,
            ),
        )
        _add_column_if_missing(
            inspector,
            "audit_results",
            sa.Column("llm_summary", postgresql.JSONB(), nullable=True),
        )

    # 3. violations extensions
    if _table_exists(inspector, "violations"):
        _add_column_if_missing(
            inspector,
            "violations",
            sa.Column("turn_id", sa.Uuid(), nullable=True),
        )
        _add_column_if_missing(
            inspector,
            "violations",
            sa.Column("turn_sequence", sa.Integer(), nullable=True),
        )
        _add_column_if_missing(
            inspector,
            "violations",
            sa.Column(
                "detector_source",
                sa.String(length=32),
                server_default="DETERMINISTIC",
                nullable=False,
            ),
        )
        _add_column_if_missing(
            inspector,
            "violations",
            sa.Column("rule_key", sa.String(length=64), nullable=True),
        )
        _add_column_if_missing(
            inspector,
            "violations",
            sa.Column(
                "evidence_metadata",
                postgresql.JSONB(),
                server_default=sa.text("'{}'::jsonb"),
                nullable=False,
            ),
        )
        _add_column_if_missing(
            inspector,
            "violations",
            sa.Column("suppressed", sa.Boolean(), server_default=sa.false(), nullable=False),
        )
        inspector = sa.inspect(bind)
        has_turn_fk = any(
            fk.get("constrained_columns") == ["turn_id"]
            for fk in inspector.get_foreign_keys("violations")
        )
        if not has_turn_fk:
            op.create_foreign_key(
                "violations_turn_id_fkey",
                "violations",
                "conversation_turns",
                ["turn_id"],
                ["id"],
                ondelete="RESTRICT",
            )
        _create_index_if_missing(inspector, "ix_violations_turn_id", "violations", ["turn_id"])
        _create_index_if_missing(inspector, "ix_violations_rule_key", "violations", ["rule_key"])

    # 4. human_reviews extensions
    if _table_exists(inspector, "human_reviews"):
        _add_column_if_missing(
            inspector,
            "human_reviews",
            sa.Column("assigned_to", sa.String(length=128), nullable=True),
        )
        _add_column_if_missing(
            inspector,
            "human_reviews",
            sa.Column(
                "workflow_state",
                sa.String(length=32),
                server_default="OPEN",
                nullable=False,
            ),
        )
        _add_column_if_missing(
            inspector,
            "human_reviews",
            sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        )
        inspector = sa.inspect(bind)
        _create_index_if_missing(
            inspector, "ix_human_reviews_assigned_to", "human_reviews", ["assigned_to"]
        )

    # 5. outbox_events extensions
    if _table_exists(inspector, "outbox_events"):
        _add_column_if_missing(
            inspector,
            "outbox_events",
            sa.Column("attempt_count", sa.Integer(), server_default="0", nullable=False),
        )
        _add_column_if_missing(
            inspector,
            "outbox_events",
            sa.Column("last_error", sa.Text(), nullable=True),
        )
        _add_column_if_missing(
            inspector,
            "outbox_events",
            sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True),
        )
        inspector = sa.inspect(bind)
        _create_index_if_missing(
            inspector, "ix_outbox_events_next_attempt_at", "outbox_events", ["next_attempt_at"]
        )
        _create_index_if_missing(
            inspector,
            "ix_outbox_events_unpublished_next",
            "outbox_events",
            ["published_at", "next_attempt_at", "created_at"],
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if _table_exists(inspector, "outbox_events"):
        _drop_index_if_exists(inspector, "ix_outbox_events_unpublished_next", "outbox_events")
        _drop_index_if_exists(inspector, "ix_outbox_events_next_attempt_at", "outbox_events")
        _drop_column_if_exists(inspector, "outbox_events", "next_attempt_at")
        _drop_column_if_exists(inspector, "outbox_events", "last_error")
        _drop_column_if_exists(inspector, "outbox_events", "attempt_count")

    if _table_exists(inspector, "human_reviews"):
        _drop_index_if_exists(inspector, "ix_human_reviews_assigned_to", "human_reviews")
        _drop_column_if_exists(inspector, "human_reviews", "reviewed_at")
        _drop_column_if_exists(inspector, "human_reviews", "workflow_state")
        _drop_column_if_exists(inspector, "human_reviews", "assigned_to")

    if _table_exists(inspector, "violations"):
        _drop_index_if_exists(inspector, "ix_violations_rule_key", "violations")
        _drop_index_if_exists(inspector, "ix_violations_turn_id", "violations")
        if "violations_turn_id_fkey" in _fk_names(inspector, "violations"):
            op.drop_constraint("violations_turn_id_fkey", "violations", type_="foreignkey")
        _drop_column_if_exists(inspector, "violations", "suppressed")
        _drop_column_if_exists(inspector, "violations", "evidence_metadata")
        _drop_column_if_exists(inspector, "violations", "rule_key")
        _drop_column_if_exists(inspector, "violations", "detector_source")
        _drop_column_if_exists(inspector, "violations", "turn_sequence")
        _drop_column_if_exists(inspector, "violations", "turn_id")

    if _table_exists(inspector, "audit_results"):
        _drop_column_if_exists(inspector, "audit_results", "llm_summary")
        _drop_column_if_exists(inspector, "audit_results", "deterministic_summary")
        _drop_column_if_exists(inspector, "audit_results", "policy_snapshot")

    if _table_exists(inspector, "users"):
        _drop_index_if_exists(inspector, "ix_users_username", "users")
        op.drop_table("users")

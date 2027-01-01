"""Initial schema: devices, IP history, interfaces, traffic, daily usage, runs, adapters.

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SCOPE_ENTITY_DIRECTION = (
    "(measurement_scope = 'device' AND device_id IS NOT NULL AND interface_id IS NULL "
    "AND direction IN ('upload', 'download')) OR "
    "(measurement_scope = 'interface' AND interface_id IS NOT NULL AND device_id IS NULL "
    "AND direction IN ('in', 'out'))"
)


def upgrade() -> None:
    op.create_table(
        "devices",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("device_id", sa.String(length=80), nullable=False),
        sa.Column("mac_address", sa.String(length=32), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=True),
        sa.Column("vendor", sa.String(length=255), nullable=True),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=True),
        sa.Column("identity_confidence", sa.String(length=16), nullable=True),
        sa.Column("mac_locally_administered", sa.Boolean(), nullable=False),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_devices"),
        sa.UniqueConstraint("device_id", name="uq_devices_device_id"),
        sa.UniqueConstraint("mac_address", name="uq_devices_mac_address"),
        sa.CheckConstraint(
            "identity_confidence IS NULL OR identity_confidence IN ('high', 'medium', 'low')",
            name="ck_devices_identity_confidence",
        ),
    )

    op.create_table(
        "interfaces",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("agent_key", sa.String(length=255), nullable=False),
        sa.Column("interface_index", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=True),
        sa.Column("description", sa.String(length=512), nullable=True),
        sa.Column("mac_address", sa.String(length=32), nullable=True),
        sa.Column("interface_type", sa.Integer(), nullable=True),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_interfaces"),
        sa.UniqueConstraint("agent_key", "interface_index", name="uq_interfaces_agent_index"),
    )

    op.create_table(
        "collection_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("run_key", sa.String(length=64), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("finished_at", sa.DateTime(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("complete", sa.Boolean(), nullable=False),
        sa.Column("snmp_status", sa.String(length=64), nullable=True),
        sa.Column("ipfix_status", sa.String(length=64), nullable=True),
        sa.Column("trigger", sa.String(length=32), nullable=False),
        sa.Column("warnings", sa.JSON(), nullable=False),
        sa.Column("errors", sa.JSON(), nullable=False),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_collection_runs"),
        sa.UniqueConstraint("run_key", name="uq_collection_runs_run_key"),
        sa.CheckConstraint("status IN ('success', 'partial', 'error')", name="ck_collection_runs_status"),
    )
    op.create_index("ix_collection_runs_started_at", "collection_runs", ["started_at"])
    op.create_index("ix_collection_runs_status_started", "collection_runs", ["status", "started_at"])

    op.create_table(
        "device_ip_history",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("device_id", sa.String(length=80), nullable=False),
        sa.Column("ip_address", sa.String(length=45), nullable=False),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.Column("ended_at", sa.DateTime(), nullable=True),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("confidence", sa.String(length=16), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_device_ip_history"),
        sa.ForeignKeyConstraint(
            ["device_id"], ["devices.device_id"], name="fk_device_ip_history_device_id_devices", ondelete="RESTRICT"
        ),
    )
    op.create_index("ix_device_ip_history_ip_address", "device_ip_history", ["ip_address"])
    op.create_index("ix_device_ip_history_ip_last_seen", "device_ip_history", ["ip_address", "last_seen"])
    op.create_index(
        "ix_device_ip_history_device_ip_first_seen",
        "device_ip_history",
        ["device_id", "ip_address", "first_seen"],
    )
    op.create_index("ix_device_ip_history_active", "device_ip_history", ["ip_address", "ended_at"])

    op.create_table(
        "traffic_samples",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("timestamp", sa.DateTime(), nullable=False),
        sa.Column("measurement_scope", sa.String(length=16), nullable=False),
        sa.Column("device_id", sa.String(length=80), nullable=True),
        sa.Column("interface_id", sa.Integer(), nullable=True),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("direction", sa.String(length=16), nullable=False),
        sa.Column("bytes", sa.BigInteger(), nullable=False),
        sa.Column("reliability", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.String(length=16), nullable=True),
        sa.Column("coverage", sa.String(length=16), nullable=False),
        sa.Column("attribution_basis", sa.String(length=32), nullable=True),
        sa.Column("adapter", sa.String(length=128), nullable=True),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.Column("ingest_key", sa.String(length=64), nullable=False),
        sa.Column("collection_run_id", sa.Integer(), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_traffic_samples"),
        sa.UniqueConstraint("ingest_key", name="uq_traffic_samples_ingest_key"),
        sa.ForeignKeyConstraint(
            ["device_id"], ["devices.device_id"], name="fk_traffic_samples_device_id_devices", ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["interface_id"], ["interfaces.id"], name="fk_traffic_samples_interface_id_interfaces", ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["collection_run_id"],
            ["collection_runs.id"],
            name="fk_traffic_samples_collection_run_id_collection_runs",
            ondelete="SET NULL",
        ),
        sa.CheckConstraint("bytes >= 0", name="ck_traffic_samples_bytes_non_negative"),
        sa.CheckConstraint(
            "measurement_scope IN ('interface', 'device')",
            name="ck_traffic_samples_measurement_scope",
        ),
        sa.CheckConstraint("source IN ('snmp', 'ipfix')", name="ck_traffic_samples_source"),
        sa.CheckConstraint(
            "reliability IN ('exact', 'sampled', 'unknown')", name="ck_traffic_samples_reliability"
        ),
        sa.CheckConstraint(
            "coverage IN ('complete', 'partial', 'unknown')", name="ck_traffic_samples_coverage"
        ),
        sa.CheckConstraint(_SCOPE_ENTITY_DIRECTION, name="ck_traffic_samples_scope_entity_direction"),
    )
    op.create_index("ix_traffic_samples_timestamp", "traffic_samples", ["timestamp"])
    op.create_index("ix_traffic_samples_device_timestamp", "traffic_samples", ["device_id", "timestamp"])
    op.create_index("ix_traffic_samples_interface_timestamp", "traffic_samples", ["interface_id", "timestamp"])
    op.create_index(
        "ix_traffic_samples_scope_source_reliability_timestamp",
        "traffic_samples",
        ["measurement_scope", "source", "reliability", "timestamp"],
    )
    op.create_index("ix_traffic_samples_collection_run", "traffic_samples", ["collection_run_id"])

    op.create_table(
        "daily_usage",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("date", sa.Date(), nullable=False),
        sa.Column("measurement_scope", sa.String(length=16), nullable=False),
        sa.Column("device_id", sa.String(length=80), nullable=True),
        sa.Column("interface_id", sa.Integer(), nullable=True),
        sa.Column("scope_key", sa.String(length=128), nullable=False),
        sa.Column("direction", sa.String(length=16), nullable=False),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("reliability", sa.String(length=16), nullable=False),
        sa.Column("total_bytes", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_daily_usage"),
        sa.UniqueConstraint(
            "date",
            "measurement_scope",
            "scope_key",
            "direction",
            "source",
            "reliability",
            name="uq_daily_usage_key",
        ),
        sa.ForeignKeyConstraint(
            ["device_id"], ["devices.device_id"], name="fk_daily_usage_device_id_devices", ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["interface_id"], ["interfaces.id"], name="fk_daily_usage_interface_id_interfaces", ondelete="RESTRICT"
        ),
        sa.CheckConstraint("total_bytes >= 0", name="ck_daily_usage_total_bytes_non_negative"),
        sa.CheckConstraint(
            "measurement_scope IN ('interface', 'device')",
            name="ck_daily_usage_measurement_scope",
        ),
        sa.CheckConstraint("source IN ('snmp', 'ipfix')", name="ck_daily_usage_source"),
        sa.CheckConstraint(
            "reliability IN ('exact', 'sampled', 'unknown')", name="ck_daily_usage_reliability"
        ),
        sa.CheckConstraint(_SCOPE_ENTITY_DIRECTION, name="ck_daily_usage_scope_entity_direction"),
    )
    op.create_index("ix_daily_usage_date", "daily_usage", ["date"])
    op.create_index("ix_daily_usage_device_date", "daily_usage", ["device_id", "date"])
    op.create_index("ix_daily_usage_interface_date", "daily_usage", ["interface_id", "date"])

    op.create_table(
        "adapter_status",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("adapter_name", sa.String(length=64), nullable=False),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("configured", sa.Boolean(), nullable=False),
        sa.Column("healthy", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(length=64), nullable=True),
        sa.Column("capabilities", sa.JSON(), nullable=False),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("last_error", sa.String(length=1024), nullable=True),
        sa.Column("last_checked_at", sa.DateTime(), nullable=True),
        sa.Column("last_success_at", sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_adapter_status"),
        sa.UniqueConstraint("adapter_name", name="uq_adapter_status_adapter_name"),
        sa.CheckConstraint("source IN ('snmp', 'ipfix')", name="ck_adapter_status_source"),
    )


def downgrade() -> None:
    op.drop_table("adapter_status")
    op.drop_index("ix_daily_usage_interface_date", table_name="daily_usage")
    op.drop_index("ix_daily_usage_device_date", table_name="daily_usage")
    op.drop_index("ix_daily_usage_date", table_name="daily_usage")
    op.drop_table("daily_usage")
    op.drop_index("ix_traffic_samples_collection_run", table_name="traffic_samples")
    op.drop_index("ix_traffic_samples_scope_source_reliability_timestamp", table_name="traffic_samples")
    op.drop_index("ix_traffic_samples_interface_timestamp", table_name="traffic_samples")
    op.drop_index("ix_traffic_samples_device_timestamp", table_name="traffic_samples")
    op.drop_index("ix_traffic_samples_timestamp", table_name="traffic_samples")
    op.drop_table("traffic_samples")
    op.drop_index("ix_device_ip_history_active", table_name="device_ip_history")
    op.drop_index("ix_device_ip_history_device_ip_first_seen", table_name="device_ip_history")
    op.drop_index("ix_device_ip_history_ip_last_seen", table_name="device_ip_history")
    op.drop_index("ix_device_ip_history_ip_address", table_name="device_ip_history")
    op.drop_table("device_ip_history")
    op.drop_index("ix_collection_runs_status_started", table_name="collection_runs")
    op.drop_index("ix_collection_runs_started_at", table_name="collection_runs")
    op.drop_table("collection_runs")
    op.drop_table("interfaces")
    op.drop_table("devices")

"""Deterministic E2E database seeding (test-only, never imported by the app).

Usage:
    python seed_db.py --db-url sqlite:///.../e2e.db --seed full|empty|none

- full: migrate and insert a deterministic, relative-to-now dataset (devices, IP history,
  interfaces, hourly traffic samples and persisted IPFIX adapter status).
- empty: migrate only (no data) -> exercises empty states.
- none: do not migrate (empty SQLite file) -> exercises 503 database unavailable.
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[3] / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402

from app.adapters.base import MeasurementScope  # noqa: E402
from app.adapters.per_device_traffic import AdapterHealth, PerDeviceTrafficCapabilities  # noqa: E402
from app.adapters.snmp.errors import HealthStatus  # noqa: E402
from app.adapters.snmp.models import SnmpCapabilities  # noqa: E402
from app.core.device_traffic import (  # noqa: E402
    AttributionBasis,
    DeviceIdentityBasis,
    DeviceTrafficSample,
    DeviceTrafficSource,
    TrafficCoverage,
    TrafficDirection,
    TrafficReliability,
)
from app.core.devices import (  # noqa: E402
    Confidence,
    DeviceObservation,
    DeviceSource,
    merge_observations,
)
from app.core.traffic import CounterDelta, DeltaStatus, TrafficDelta  # noqa: E402
from app.db import create_db_engine, create_session_factory  # noqa: E402
from app.schemas.collector import (  # noqa: E402
    CollectorResult,
    GatewaySummary,
    InterfaceSnapshot,
    IpfixCollectorSummary,
    IpfixConfigView,
    IpfixInventorySummary,
    SnmpSummary,
    TrafficSummary,
)
from app.services.inventory_snapshot import InventoryInterface, InventorySnapshot  # noqa: E402
from app.services.persistence import PersistenceService  # noqa: E402

AGENT = "192.168.1.1:161"

# (mac, ip, hostname, confidence, source)
MAIN_DEVICES = [
    ("a8:bb:cc:dd:ee:01", "192.168.1.10", "laptop-amir", Confidence.HIGH, DeviceSource.ARP_CACHE),
    ("a8:bb:cc:dd:ee:02", "192.168.1.20", "pixel-phone", Confidence.HIGH, DeviceSource.ARP_CACHE),
    ("a8:bb:cc:dd:ee:03", "192.168.1.30", "living-room-tv", Confidence.MEDIUM, DeviceSource.SNMP_IP_NET_TO_PHYSICAL),
    ("a8:bb:cc:dd:ee:04", "192.168.1.40", "nas-backup", Confidence.MEDIUM, DeviceSource.SNMP_IP_NET_TO_PHYSICAL),
]
AMBIGUOUS_DEVICES = [
    ("02:11:22:33:44:55", "192.168.1.99", "guest-phone", Confidence.LOW, DeviceSource.ARP_CACHE),
    ("a8:bb:cc:dd:ee:06", "192.168.1.99", "unknown-device", Confidence.LOW, DeviceSource.SNMP_IP_NET_TO_MEDIA),
]
SENSOR_COUNT = 24

INTERFACES = [
    (1, "eth0", "WAN uplink (ethernet)", "a8:bb:cc:dd:ee:fe", 6),
    (2, "br-lan", "LAN bridge", "a8:bb:cc:dd:ee:ff", 6),
    (3, "wlan0", "2.4 GHz WLAN", "a8:bb:cc:dd:ee:fd", 71),
]


def _sensors() -> list[tuple[str, str, str, Confidence, DeviceSource]]:
    items = []
    for index in range(1, SENSOR_COUNT + 1):
        mac = f"a8:bb:cc:dd:ef:{index:02x}"
        items.append((mac, f"192.168.2.{index}", f"sensor-{index:02d}", Confidence.HIGH, DeviceSource.ARP_CACHE))
    return items


def _observation(mac: str, ip: str, hostname: str, confidence: Confidence, source: DeviceSource, ts: datetime):
    return DeviceObservation(
        source=source,
        ip_address=ip,
        mac_address=mac,
        confidence=confidence,
        observed_at=ts,
        hostname=hostname,
        entry_type="dynamic",
    )


def _device_sample(device_id: str, direction: TrafficDirection, reliability: TrafficReliability, bytes_: int, ts: datetime):
    return DeviceTrafficSample(
        device_id=device_id,
        source=DeviceTrafficSource.IPFIX,
        attribution_basis=AttributionBasis.PRE_NAT_LAN_FLOW,
        direction=direction,
        bytes=bytes_,
        timestamp=ts,
        reliability=reliability,
        confidence=Confidence.MEDIUM,
        coverage=TrafficCoverage.UNKNOWN,
        adapter="ipfix-flow-receiver",
    )


def _alembic_upgrade(db_url: str) -> None:
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(config, "head")


def seed_full(db_url: str) -> None:
    _alembic_upgrade(db_url)
    engine = create_db_engine(db_url)
    try:
        SessionLocal = create_session_factory(engine)
        persistence = PersistenceService(SessionLocal)
        base = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)

        # One earlier run so laptop-amir has a closed IP ownership period.
        old_ts = base - timedelta(hours=48)
        old_observations = [
            _observation("a8:bb:cc:dd:ee:01", "192.168.1.11", "laptop-amir", Confidence.HIGH, DeviceSource.ARP_CACHE, old_ts),
            *[_observation(m, ip, h, c, s, old_ts) for m, ip, h, c, s in MAIN_DEVICES[1:]],
        ]
        old_devices, old_conflicts = merge_observations(old_observations, discovery_timestamp=old_ts)
        old_snapshot = InventorySnapshot(collected_at=old_ts, devices=old_devices, conflicts=old_conflicts)
        old_result = CollectorResult(
            collected_at=old_ts,
            gateway=GatewaySummary(address="192.168.1.1", interface="eth0", metric=100, source="proc_net_route"),
            snmp=SnmpSummary(host="192.168.1.1", port=161, version="2c", available=True, status=HealthStatus.OK),
            interfaces=[],
            capabilities=SnmpCapabilities(),
            traffic=TrafficSummary(),
        )
        persistence.save_collector_result(
            old_result, old_snapshot, started_at=old_ts, finished_at=old_ts + timedelta(seconds=1), trigger="api_poll"
        )

        all_devices = MAIN_DEVICES + AMBIGUOUS_DEVICES + _sensors()
        for hour in range(23, -1, -1):
            ts = base - timedelta(hours=hour)
            observations = [
                _observation(mac, ip, host, conf, src, ts) for mac, ip, host, conf, src in all_devices
            ]
            devices, conflicts = merge_observations(observations, discovery_timestamp=ts)
            interfaces = [
                InventoryInterface(
                    agent_key=AGENT,
                    interface_index=index,
                    name=name,
                    description=desc,
                    mac_address=mac,
                    interface_type=itype,
                    observed_at=ts,
                )
                for index, name, desc, mac, itype in INTERFACES
            ]
            snapshot = InventorySnapshot(
                collected_at=ts, devices=devices, conflicts=conflicts, interfaces=interfaces, truncated=False
            )

            iface_snapshots = []
            for index, name, desc, mac, itype in INTERFACES:
                in_bytes = 2_500_000 + (hour * 173_000) % 4_000_000 + index * 350_000
                out_bytes = 700_000 + (hour * 61_000) % 1_800_000 + index * 90_000
                iface_snapshots.append(
                    InterfaceSnapshot(
                        index=index,
                        if_descr=desc,
                        if_name=name,
                        if_phys_address=mac,
                        if_type=itype,
                        if_admin_status=1,
                        if_oper_status=1 if index != 3 or hour % 5 != 0 else 2,
                        delta=TrafficDelta(
                            target_id=f"interface:{index}",
                            scope=MeasurementScope.INTERFACE,
                            previous_timestamp=ts - timedelta(seconds=60),
                            current_timestamp=ts,
                            elapsed_seconds=60.0,
                            reboot_detected=False,
                            in_delta=CounterDelta(
                                status=DeltaStatus.NORMAL,
                                bytes=in_bytes,
                                previous_value=1_000_000,
                                current_value=1_000_000 + in_bytes,
                                width=64,
                            ),
                            out_delta=CounterDelta(
                                status=DeltaStatus.NORMAL,
                                bytes=out_bytes,
                                previous_value=500_000,
                                current_value=500_000 + out_bytes,
                                width=64,
                            ),
                        ),
                    )
                )

            samples = [
                _device_sample("mac:a8:bb:cc:dd:ee:01", TrafficDirection.UPLOAD, TrafficReliability.EXACT, 180_000 + hour * 12_000, ts),
                _device_sample("mac:a8:bb:cc:dd:ee:01", TrafficDirection.DOWNLOAD, TrafficReliability.EXACT, 900_000 + hour * 45_000, ts),
                _device_sample("mac:a8:bb:cc:dd:ee:02", TrafficDirection.UPLOAD, TrafficReliability.SAMPLED, 60_000, ts),
                _device_sample("mac:a8:bb:cc:dd:ee:02", TrafficDirection.DOWNLOAD, TrafficReliability.SAMPLED, 420_000, ts),
                _device_sample("mac:a8:bb:cc:dd:ee:03", TrafficDirection.DOWNLOAD, TrafficReliability.UNKNOWN, 250_000, ts),
                _device_sample("mac:a8:bb:cc:dd:ee:04", TrafficDirection.UPLOAD, TrafficReliability.EXACT, 95_000, ts),
            ]

            ipfix_summary = IpfixCollectorSummary(
                enabled=True,
                status="traffic_observed_mixed_reliability",
                configured=True,
                adapter="ipfix-flow-receiver",
                config=IpfixConfigView(
                    enabled=True,
                    bind_host="127.0.0.1",
                    bind_port=4739,
                    local_subnets=["192.168.1.0/24"],
                    router_addresses=["192.168.1.1"],
                    allowed_exporters=["192.168.1.1"],
                    inventory_refresh_seconds=300.0,
                ),
                health=AdapterHealth(healthy=True, detail="UDP receiver listening on 127.0.0.1:4739"),
                capabilities=PerDeviceTrafficCapabilities(
                    adapter="ipfix-flow-receiver",
                    configured=True,
                    per_device_traffic=True,
                    supported_sources=[DeviceTrafficSource.IPFIX],
                    supported_directions=[TrafficDirection.UPLOAD, TrafficDirection.DOWNLOAD],
                    reliability_modes=[
                        TrafficReliability.EXACT,
                        TrafficReliability.SAMPLED,
                        TrafficReliability.UNKNOWN,
                    ],
                    separates_lan_local_traffic=True,
                    identity_basis=DeviceIdentityBasis.IP,
                ),
                samples=samples,
                diagnostics=[],
                ignored_flow_counts={"lan_local": 14, "router_originated": 3},
                inventory=IpfixInventorySummary(
                    device_count=len(devices),
                    collected_at=ts,
                    refresh_interval_seconds=300.0,
                    refresh_due=False,
                    refreshed_this_pass=True,
                    truncated=False,
                    source_error_count=0,
                ),
            )

            result = CollectorResult(
                collected_at=ts,
                gateway=GatewaySummary(address="192.168.1.1", interface="eth0", metric=100, source="proc_net_route"),
                snmp=SnmpSummary(host="192.168.1.1", port=161, version="2c", available=True, status=HealthStatus.OK),
                interfaces=iface_snapshots,
                capabilities=SnmpCapabilities(),
                traffic=TrafficSummary(interface_counters_collected=True, deltas_computed=True),
                ipfix=ipfix_summary,
            )
            persistence.save_collector_result(
                result, snapshot, started_at=ts, finished_at=ts + timedelta(seconds=2), trigger="api_poll"
            )
    finally:
        engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db-url", required=True)
    parser.add_argument("--seed", choices=["full", "empty", "none"], default="full")
    parser.add_argument("--reset", action="store_true")
    args = parser.parse_args()

    if args.reset and args.db_url.startswith("sqlite:///"):
        db_path = Path(args.db_url.removeprefix("sqlite:///"))
        if db_path.exists():
            db_path.unlink()
    if args.seed == "full":
        seed_full(args.db_url)
    elif args.seed == "empty":
        _alembic_upgrade(args.db_url)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

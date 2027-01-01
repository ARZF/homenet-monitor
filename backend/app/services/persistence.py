"""Independent persistence service: saves CollectorResult + InventorySnapshot idempotently.

Collector and adapters never import SQLAlchemy. All writes for one collection pass happen
in a single transaction; any failure rolls everything back, leaving previous data intact.

Idempotency:
- ``collection_runs.run_key`` = SHA-256(collected_at UTC + canonical normalized result).
  Re-saving the same result returns the existing run with ``created=False`` and no writes.
- ``traffic_samples.ingest_key`` = SHA-256(run_key, ordinal, canonical sample fields),
  inserted with ``ON CONFLICT(ingest_key) DO NOTHING``. Two different runs with identical
  timestamps/bytes are NOT deleted; only a replay of the same run/sample is deduplicated.
- ``daily_usage`` is rebuilt for affected UTC dates from the stored traffic samples.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import date, datetime, timezone
from enum import Enum

from pydantic import BaseModel
from sqlalchemy.orm import Session, sessionmaker

from app.adapters.per_device_traffic import PerDeviceTrafficCapabilities
from app.core.devices import Confidence, normalize_ipv4
from app.models import AdapterStatus, CollectionRun, Device, DeviceIpHistory, Interface, TrafficSample
from app.repositories import (
    AdapterStatusRepository,
    CollectionRunRepository,
    DailyUsageRepository,
    DeviceRepository,
    InterfaceRepository,
    TrafficRepository,
)
from app.schemas.collector import CollectorResult
from app.services.inventory_snapshot import (
    InventoryInterface,
    InventorySnapshot,
    interfaces_from_collector_result,
)

_SNMP_ADAPTER = "snmp-if-mib"
_IPFIX_ADAPTER = "ipfix-flow-receiver"
_CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2, None: -1}
_VALID_DELTA_STATUSES = frozenset({"normal", "wrapped"})


class PersistenceError(RuntimeError):
    """Raised when a collection result could not be persisted (transaction rolled back)."""


@dataclass(frozen=True)
class PersistenceResult:
    created: bool
    collection_run_id: int
    inserted_samples: int = 0
    skipped_samples: int = 0
    affected_dates: tuple[date, ...] = ()


def _ensure_utc(value: datetime, *, field: str = "timestamp") -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field} must be a timezone-aware datetime")
    return value.astimezone(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return _ensure_utc(value).isoformat().replace("+00:00", "Z")


def _json_ready(value):
    if isinstance(value, datetime):
        return _iso(value)
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, BaseModel):
        return _json_ready(value.model_dump(mode="python"))
    if isinstance(value, dict):
        return {str(key): _json_ready(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_ready(item) for item in value]
    if isinstance(value, date):
        return value.isoformat()
    return value


def _canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _compute_run_key(collected_at: datetime, normalized_result: dict) -> str:
    payload = f"{_iso(collected_at)}|{_canonical_json(normalized_result)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _compute_ingest_key(run_key: str, ordinal: int, fields: dict) -> str:
    payload = _canonical_json({"run_key": run_key, "ordinal": ordinal, "sample": fields})
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _max_dt(existing: datetime | None, candidate: datetime) -> datetime:
    if existing is None:
        return candidate
    return existing if existing >= candidate else candidate


def _run_status(result: CollectorResult) -> str:
    if result.complete and not result.errors:
        return "success"
    has_data = bool(
        result.gateway is not None
        or result.snmp.available
        or result.interfaces
        or (result.ipfix is not None and result.ipfix.enabled)
    )
    return "partial" if has_data else "error"


def _snmp_status(result: CollectorResult) -> str:
    if result.snmp.status is not None:
        return result.snmp.status.value
    return "not_configured" if result.snmp.host is None else "unavailable"


def _ipfix_status(result: CollectorResult) -> str:
    return result.ipfix.status if result.ipfix is not None else "disabled"


def _first_error(result: CollectorResult, stages: set[str], operations: set[str] | None = None) -> str | None:
    for error in result.errors:
        if error.stage in stages or (operations is not None and error.operation in operations):
            return error.detail
    return None


class PersistenceService:
    """Transaction-safe persistence boundary independent from Collector/adapters."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def save_collector_result(
        self,
        result: CollectorResult,
        snapshot: InventorySnapshot | None = None,
        *,
        started_at: datetime | None = None,
        finished_at: datetime | None = None,
        trigger: str = "poll",
    ) -> PersistenceResult:
        collected_at = _ensure_utc(result.collected_at, field="collected_at")
        started = _ensure_utc(started_at or collected_at, field="started_at")
        finished = _ensure_utc(finished_at or collected_at, field="finished_at")
        if finished < started:
            raise ValueError("finished_at must not be earlier than started_at")

        normalized_result = _json_ready(result)
        run_key = _compute_run_key(collected_at, normalized_result)

        with self._session_factory() as session:
            try:
                saved = self._save_in_transaction(
                    session,
                    result,
                    snapshot,
                    collected_at=collected_at,
                    started_at=started,
                    finished_at=finished,
                    trigger=trigger,
                    normalized_result=normalized_result,
                    run_key=run_key,
                )
                session.commit()
                return saved
            except Exception as exc:
                session.rollback()
                if isinstance(exc, PersistenceError):
                    raise
                raise PersistenceError(f"failed to persist collection result: {type(exc).__name__}: {exc}") from exc

    def _save_in_transaction(
        self,
        session: Session,
        result: CollectorResult,
        snapshot: InventorySnapshot | None,
        *,
        collected_at: datetime,
        started_at: datetime,
        finished_at: datetime,
        trigger: str,
        normalized_result: dict,
        run_key: str,
    ) -> PersistenceResult:
        runs = CollectionRunRepository(session)
        existing = runs.get_by_run_key(run_key)
        if existing is not None:
            return PersistenceResult(created=False, collection_run_id=existing.id)

        snapshot = snapshot or InventorySnapshot(collected_at=collected_at)
        snapshot_time = _ensure_utc(snapshot.collected_at, field="snapshot.collected_at")
        devices = DeviceRepository(session)
        interfaces = InterfaceRepository(session)
        traffic = TrafficRepository(session)
        daily = DailyUsageRepository(session)
        adapters = AdapterStatusRepository(session)

        # 1. Upsert devices (never create devices from IPFIX samples; never hard-delete).
        snapshot_devices: dict[str, Device] = {}
        for item in snapshot.devices:
            if item.device_id in snapshot_devices:
                raise PersistenceError(f"duplicate device_id in inventory snapshot: {item.device_id!r}")
            metadata = {
                "sources": sorted({source.value for source in item.sources}),
                "ambiguous": bool(item.ambiguous),
                "online_status": item.online_status.value,
                "discovery_timestamp": _iso(item.discovery_timestamp),
                "observation_count": len(item.observations),
                "conflicting_ips": sorted(
                    {
                        conflict.ip_address
                        for conflict in snapshot.conflicts
                        if item.mac_address in conflict.mac_addresses
                    }
                ),
            }
            row = devices.get(item.device_id)
            if row is None:
                row = Device(
                    device_id=item.device_id,
                    mac_address=item.mac_address,
                    hostname=item.hostname,
                    vendor=None,
                    first_seen=snapshot_time,
                    last_seen=snapshot_time,
                    identity_confidence=item.confidence.value,
                    mac_locally_administered=item.mac_locally_administered,
                    metadata_json=metadata,
                )
                devices.add(row)
            else:
                row.mac_address = item.mac_address
                if item.hostname is not None:
                    row.hostname = item.hostname
                row.last_seen = _max_dt(row.last_seen, snapshot_time)
                row.identity_confidence = item.confidence.value
                row.mac_locally_administered = item.mac_locally_administered
                row.metadata_json = metadata
            snapshot_devices[item.device_id] = row
        session.flush()

        # 2. IP ownership periods (one row per period; no unique constraint on device/ip/source).
        ambiguous_ips = self._update_ip_history(devices, snapshot, snapshot_time)
        session.flush()

        # 3. Upsert interfaces (ifIndex unique per agent only).
        interface_snapshots = list(snapshot.interfaces)
        if not interface_snapshots:
            interface_snapshots = interfaces_from_collector_result(result)
        interface_map: dict[tuple[str, int], Interface] = {}
        for item in interface_snapshots:
            observed_at = _ensure_utc(item.observed_at, field="interface.observed_at")
            row = interfaces.get_by_agent_index(item.agent_key, item.interface_index)
            if row is None:
                row = Interface(
                    agent_key=item.agent_key,
                    interface_index=item.interface_index,
                    name=item.name,
                    description=item.description,
                    mac_address=item.mac_address,
                    interface_type=item.interface_type,
                    first_seen=observed_at,
                    last_seen=observed_at,
                )
                interfaces.add(row)
            else:
                if item.name is not None:
                    row.name = item.name
                if item.description is not None:
                    row.description = item.description
                if item.mac_address is not None:
                    row.mac_address = item.mac_address
                if item.interface_type is not None:
                    row.interface_type = item.interface_type
                row.last_seen = _max_dt(row.last_seen, observed_at)
            interface_map[(item.agent_key, item.interface_index)] = row
        session.flush()

        # 4. Collection run (raw interface/delta statuses kept in metadata for provenance).
        snmp_status = _snmp_status(result)
        ipfix_status = _ipfix_status(result)
        ipfix_metadata = dict(normalized_result.get("ipfix") or {})
        ipfix_metadata.pop("samples", None)
        run_metadata = {
            "gateway": normalized_result.get("gateway"),
            "snmp": normalized_result.get("snmp"),
            "traffic": normalized_result.get("traffic"),
            "interfaces": normalized_result.get("interfaces", []),
            "truncated": bool(result.truncated),
            "unsupported_oids": normalized_result.get("unsupported_oids", []),
            "ipfix": ipfix_metadata or None,
            "snapshot_truncated": bool(snapshot.truncated),
            "snapshot_conflicts": _json_ready(snapshot.conflicts),
            "snapshot_sources": _json_ready(snapshot.sources),
            "ambiguous_ips": ambiguous_ips,
            "skipped_samples": [],
        }
        run = CollectionRun(
            run_key=run_key,
            started_at=started_at,
            finished_at=finished_at,
            status=_run_status(result),
            complete=bool(result.complete),
            snmp_status=snmp_status,
            ipfix_status=ipfix_status,
            trigger=trigger,
            warnings=list(normalized_result.get("warnings", [])),
            errors=list(normalized_result.get("errors", [])),
            metadata_json=run_metadata,
        )
        runs.add(run)
        session.flush()

        # 5. Traffic samples: interface (valid deltas only) and device (IPFIX).
        candidates: list[dict] = []
        skipped: list[dict] = []
        ordinal = 0

        agent_key = (
            f"{result.snmp.host}:{result.snmp.port}"
            if result.snmp.host is not None and result.snmp.port is not None
            else None
        )
        for interface_snapshot in sorted(result.interfaces, key=lambda item: item.index):
            if agent_key is None:
                skipped.append(
                    {
                        "stage": "snmp",
                        "scope": "interface",
                        "interface_index": interface_snapshot.index,
                        "status": "missing_agent_key",
                        "detail": "interface delta skipped: SNMP target host/port is unknown",
                    }
                )
                continue
            interface_row = interface_map.get((agent_key, interface_snapshot.index))
            if interface_row is None:
                skipped.append(
                    {
                        "stage": "snmp",
                        "scope": "interface",
                        "interface_index": interface_snapshot.index,
                        "status": "unknown_interface",
                        "detail": "interface delta skipped: interface is not present in the snapshot",
                    }
                )
                continue
            delta = interface_snapshot.delta
            if delta is None:
                continue
            for direction, counter_delta in (("in", delta.in_delta), ("out", delta.out_delta)):
                if counter_delta.bytes is None or counter_delta.status.value not in _VALID_DELTA_STATUSES:
                    continue  # reset/ambiguous/insufficient_data never become traffic samples
                metadata = _json_ready(
                    {
                        "delta_status": counter_delta.status.value,
                        "previous_value": counter_delta.previous_value,
                        "current_value": counter_delta.current_value,
                        "width": counter_delta.width,
                        "detail": counter_delta.detail,
                        "previous_timestamp": delta.previous_timestamp,
                        "current_timestamp": delta.current_timestamp,
                        "elapsed_seconds": delta.elapsed_seconds,
                        "reboot_detected": delta.reboot_detected,
                        "discontinuity_detected": delta.discontinuity_detected,
                        "if_descr": interface_snapshot.if_descr,
                        "if_name": interface_snapshot.if_name,
                    }
                )
                fields = {
                    "timestamp": _iso(collected_at),
                    "measurement_scope": "interface",
                    "device_id": None,
                    "interface_id": interface_row.id,
                    "interface_agent_key": agent_key,
                    "interface_index": interface_snapshot.index,
                    "source": "snmp",
                    "direction": direction,
                    "bytes": int(counter_delta.bytes),
                    "reliability": "exact",
                    "confidence": None,
                    "coverage": "unknown",
                    "attribution_basis": None,
                    "adapter": result.traffic.adapter,
                    "metadata": metadata,
                }
                candidates.append(
                    {
                        "ordinal": ordinal,
                        "ingest_key": _compute_ingest_key(run_key, ordinal, fields),
                        "values": {
                            "timestamp": collected_at,
                            "measurement_scope": "interface",
                            "device_id": None,
                            "interface_id": interface_row.id,
                            "source": "snmp",
                            "direction": direction,
                            "bytes": int(counter_delta.bytes),
                            "reliability": "exact",
                            "confidence": None,
                            "coverage": "unknown",
                            "attribution_basis": None,
                            "adapter": result.traffic.adapter,
                            "metadata": metadata,
                            "ingest_key": _compute_ingest_key(run_key, ordinal, fields),
                            "collection_run_id": run.id,
                        },
                        "date": collected_at.date(),
                        "fields": fields,
                    }
                )
                ordinal += 1

        if result.ipfix is not None:
            for sample in result.ipfix.samples:
                ordinal_for_sample = ordinal
                ordinal += 1
                sample_timestamp = _ensure_utc(sample.timestamp, field="sample.timestamp")
                device_id = sample.device_id
                if devices.get(device_id) is None:
                    skipped.append(
                        {
                            "stage": "ipfix",
                            "scope": "device",
                            "device_id": device_id,
                            "status": "unknown_device",
                            "detail": (
                                "IPFIX sample skipped: device is not present in the inventory "
                                "snapshot or device table (no device was fabricated)"
                            ),
                        }
                    )
                    continue
                reliability = sample.reliability.value
                coverage = sample.coverage.value
                attribution_basis = sample.attribution_basis.value
                direction = sample.direction.value
                confidence = sample.confidence.value if sample.confidence is not None else None
                metadata = {"source": sample.source.value}
                fields = {
                    "timestamp": _iso(sample_timestamp),
                    "measurement_scope": "device",
                    "device_id": device_id,
                    "interface_id": None,
                    "source": "ipfix",
                    "direction": direction,
                    "bytes": int(sample.bytes),
                    "reliability": reliability,
                    "confidence": confidence,
                    "coverage": coverage,
                    "attribution_basis": attribution_basis,
                    "adapter": sample.adapter or result.ipfix.adapter,
                    "metadata": metadata,
                }
                ingest_key = _compute_ingest_key(run_key, ordinal_for_sample, fields)
                candidates.append(
                    {
                        "ordinal": ordinal_for_sample,
                        "ingest_key": ingest_key,
                        "values": {
                            "timestamp": sample_timestamp,
                            "measurement_scope": "device",
                            "device_id": device_id,
                            "interface_id": None,
                            "source": "ipfix",
                            "direction": direction,
                            "bytes": int(sample.bytes),
                            "reliability": reliability,
                            "confidence": confidence,
                            "coverage": coverage,
                            "attribution_basis": attribution_basis,
                            "adapter": sample.adapter or result.ipfix.adapter,
                            "metadata": metadata,
                            "ingest_key": ingest_key,
                            "collection_run_id": run.id,
                        },
                        "date": sample_timestamp.date(),
                        "fields": fields,
                    }
                )

        existing_keys = traffic.existing_ingest_keys([item["ingest_key"] for item in candidates])
        inserted = 0
        for item in candidates:
            if item["ingest_key"] in existing_keys:
                inserted += 0  # already persisted; ON CONFLICT DO NOTHING also protects concurrency
                continue
            if traffic.insert_ignore_conflict(item["values"]):
                inserted += 1
        session.flush()

        # 6. Rebuild daily usage for every affected UTC date from the stored samples.
        affected_dates = sorted({item["date"] for item in candidates})
        rebuilt = daily.rebuild_for_dates(set(affected_dates))
        session.flush()

        # Skipped samples are traceable in run errors + metadata; status becomes partial.
        if skipped:
            run.errors = [*list(run.errors or []), *skipped]
            if run.status == "success":
                run.status = "partial"
        run_metadata = dict(run.metadata_json or {})
        run_metadata["skipped_samples"] = skipped
        run.metadata_json = run_metadata

        # 7. Adapter status (no secrets: SNMP community is never part of CollectorResult).
        self._update_adapters(adapters, result, collected_at)
        session.flush()

        return PersistenceResult(
            created=True,
            collection_run_id=run.id,
            inserted_samples=inserted,
            skipped_samples=len(skipped),
            affected_dates=tuple(rebuilt),
        )

    def _update_ip_history(
        self, devices: DeviceRepository, snapshot: InventorySnapshot, snapshot_time: datetime
    ) -> list[str]:
        claims: dict[str, dict[str, dict[str, str | None]]] = {}
        current_ips_by_device: dict[str, set[str]] = {}

        def rank(confidence: str | None) -> int:
            return _CONFIDENCE_RANK.get(confidence, -1) if confidence is not None else -1

        def add_claim(
            ip: str,
            device_id: str,
            source: str,
            confidence: str | None,
            *,
            overwrite: bool,
        ) -> None:
            bucket = claims.setdefault(ip, {})
            existing = bucket.get(device_id)
            if existing is None or (
                overwrite and rank(confidence) > rank(existing.get("confidence"))
            ):
                bucket[device_id] = {"source": source, "confidence": confidence}
            current_ips_by_device.setdefault(device_id, set()).add(ip)

        for device in snapshot.devices:
            current_ips_by_device.setdefault(device.device_id, set())
            observed_ips: set[str] = set()
            for observation in device.observations:
                ip = normalize_ipv4(observation.ip_address)
                if ip is None:
                    continue
                observed_ips.add(ip)
                source = getattr(observation.source, "value", str(observation.source))
                confidence = (
                    getattr(observation.confidence, "value", str(observation.confidence))
                    if observation.confidence is not None
                    else None
                )
                add_claim(ip, device.device_id, source, confidence, overwrite=True)
            fallback_source = device.sources[0].value if device.sources else "unknown"
            fallback_confidence = device.confidence.value
            for raw_ip in device.ip_addresses:
                ip = normalize_ipv4(raw_ip)
                if ip is None or ip in observed_ips:
                    continue
                add_claim(
                    ip, device.device_id, fallback_source, fallback_confidence, overwrite=False
                )

        ambiguous_ips: list[str] = []
        for ip in sorted(claims):
            owners = claims[ip]
            if len(owners) != 1:
                # Ambiguous ownership: conservatively leave existing periods untouched.
                if owners:
                    ambiguous_ips.append(ip)
                continue
            owner_id, claim = next(iter(owners.items()))
            active = devices.active_periods_for_ip(ip)
            if any(period.first_seen > snapshot_time for period in active):
                # Out-of-order snapshot: do not rewrite periods retroactively.
                continue
            own_active = [period for period in active if period.device_id == owner_id]
            for period in active:
                if period.device_id != owner_id:
                    period.ended_at = snapshot_time
            if own_active:
                keep = own_active[0]
                for duplicate in own_active[1:]:
                    duplicate.ended_at = snapshot_time
                keep.last_seen = _max_dt(keep.last_seen, snapshot_time)
                if claim.get("source"):
                    keep.source = str(claim["source"])
                if claim.get("confidence") is not None:
                    keep.confidence = claim["confidence"]
            else:
                devices.add_ip_period(
                    DeviceIpHistory(
                        device_id=owner_id,
                        ip_address=ip,
                        first_seen=snapshot_time,
                        last_seen=snapshot_time,
                        ended_at=None,
                        source=str(claim.get("source") or "unknown"),
                        confidence=claim.get("confidence"),
                    )
                )

        # A device present in a non-truncated snapshot that no longer reports one of its
        # previously active IPs has moved away from that IP: close the old period, keep the
        # history row. Devices absent from the snapshot are never auto-closed.
        if not snapshot.truncated:
            ambiguous_set = set(ambiguous_ips)
            for device_id, held_ips in current_ips_by_device.items():
                for period in devices.active_periods_for_device(device_id):
                    if (
                        period.ip_address not in held_ips
                        and period.ip_address not in ambiguous_set
                        and period.first_seen <= snapshot_time
                    ):
                        period.ended_at = snapshot_time
        return ambiguous_ips

    def _update_adapters(
        self, adapters: AdapterStatusRepository, result: CollectorResult, collected_at: datetime
    ) -> None:
        snmp_previous = adapters.get(_SNMP_ADAPTER)
        snmp_configured = result.snmp.host is not None
        snmp_healthy = result.snmp.available
        snmp_error = _first_error(
            result,
            {"snmp_health", "discovery", "traffic"},
            {"load_snmp_settings"},
        )
        adapters.upsert(
            adapter_name=_SNMP_ADAPTER,
            source="snmp",
            enabled=snmp_configured,
            configured=snmp_configured,
            healthy=snmp_healthy,
            status=_snmp_status(result),
            capabilities=result.capabilities.model_dump(mode="json"),
            config={
                "host": result.snmp.host,
                "port": result.snmp.port,
                "version": result.snmp.version,
            },
            last_error=snmp_error,
            last_checked_at=collected_at,
            last_success_at=(
                collected_at
                if snmp_healthy
                else (snmp_previous.last_success_at if snmp_previous is not None else None)
            ),
        )

        ipfix_previous = adapters.get(_IPFIX_ADAPTER)
        if result.ipfix is None:
            adapters.upsert(
                adapter_name=_IPFIX_ADAPTER,
                source="ipfix",
                enabled=False,
                configured=False,
                healthy=False,
                status="disabled",
                capabilities=PerDeviceTrafficCapabilities(adapter=_IPFIX_ADAPTER).model_dump(mode="json"),
                config={},
                last_error=None,
                last_checked_at=collected_at,
                last_success_at=ipfix_previous.last_success_at if ipfix_previous is not None else None,
            )
            return

        summary = result.ipfix
        ipfix_error = _first_error(result, {"ipfix"}, {"load_ipfix_settings"})
        if ipfix_error is None and not summary.health.healthy:
            ipfix_error = summary.health.detail
        adapters.upsert(
            adapter_name=_IPFIX_ADAPTER,
            source="ipfix",
            enabled=summary.enabled,
            configured=summary.configured,
            healthy=summary.health.healthy,
            status=summary.status,
            capabilities=summary.capabilities.model_dump(mode="json"),
            config=summary.config.model_dump(mode="json") if summary.config is not None else {},
            last_error=ipfix_error,
            last_checked_at=collected_at,
            last_success_at=(
                collected_at
                if summary.health.healthy
                else (ipfix_previous.last_success_at if ipfix_previous is not None else None)
            ),
        )

"""IF-MIB interface traffic counter collection.

Counters are interface-level measurements: ifHCInOctets/ifInOctets count octets received
*by* an interface and ifHCOutOctets/ifOutOctets count octets it transmitted. They cover
every device behind the interface and are never attributed to individual devices, and no
interface is classified as LAN or WAN here.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any, Literal, NamedTuple

from app.adapters.base import MeasurementScope
from app.core.config import SnmpSettings
from app.core.traffic import TrafficSample

from .client import SYS_UPTIME_OID, SnmpSession, WalkRow
from .errors import FATAL_STATUSES, SnmpError, SnmpUnsupportedOidError
from .models import (
    ADAPTER_SNMP_IF_MIB,
    SOURCE_IF_MIB,
    InterfaceTrafficCounters,
    OidStatus,
    OperationError,
    OperationWarning,
    SnmpCapabilities,
    TrafficCollectionResult,
    TrafficCounter,
)


class CounterSpec(NamedTuple):
    name: str
    oid: str  # column OID; the row suffix is ifIndex
    width: Literal[32, 64]


# Preferred 64-bit counters first, 32-bit fallback second.
IN_COUNTERS: tuple[CounterSpec, ...] = (
    CounterSpec("ifHCInOctets", "1.3.6.1.2.1.31.1.1.1.6", 64),
    CounterSpec("ifInOctets", "1.3.6.1.2.1.2.2.1.10", 32),
)
OUT_COUNTERS: tuple[CounterSpec, ...] = (
    CounterSpec("ifHCOutOctets", "1.3.6.1.2.1.31.1.1.1.10", 64),
    CounterSpec("ifOutOctets", "1.3.6.1.2.1.2.2.1.16", 32),
)


def _to_non_negative_int(value: Any) -> int | None:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number >= 0 else None


def _counters_from_rows(spec: CounterSpec, rows: Sequence[WalkRow]) -> dict[int, TrafficCounter]:
    """Extract one counter per ifIndex from a walked column; unparseable rows are skipped."""
    prefix = spec.oid + "."
    counters: dict[int, TrafficCounter] = {}
    for row in rows:
        if not row.oid.startswith(prefix):
            continue
        suffix = row.oid[len(prefix):]
        if not suffix.isdigit():
            continue
        value = _to_non_negative_int(row.value)
        if value is None:
            continue
        counters[int(suffix)] = TrafficCounter(
            name=spec.name,
            oid=row.oid,
            value=value,
            width=spec.width,
            measurement_scope=MeasurementScope.INTERFACE,
            source=SOURCE_IF_MIB,
        )
    return counters


async def collect_interface_traffic(settings: SnmpSettings) -> TrafficCollectionResult:
    """Collect IF-MIB interface octet counters. SNMP-level failures become result fields."""
    result = TrafficCollectionResult(
        host=settings.host,
        port=settings.port,
        version=settings.version,
        collected_at=datetime.now(timezone.utc),
    )
    try:
        async with SnmpSession(settings) as session:
            in_counters, fatal = await _collect_direction(session, result, IN_COUNTERS)
            out_counters: dict[int, TrafficCounter] = {}
            if not fatal:
                out_counters, fatal = await _collect_direction(session, result, OUT_COUNTERS)
            if not fatal:
                await _collect_uptime(session, result)

            result.counters = _merge_counts(in_counters, out_counters)
            result.capabilities = _capabilities(in_counters, out_counters)
    except SnmpError as exc:  # session could not be created (e.g. unsupported version)
        result.errors.append(OperationError(operation="session", status=exc.status, detail=exc.detail))
    return result


async def _collect_direction(
    session: SnmpSession, result: TrafficCollectionResult, specs: tuple[CounterSpec, ...]
) -> tuple[dict[int, TrafficCounter], bool]:
    """Walk the preferred column then the fallback; the preferred counter wins per interface.

    Returns counters by ifIndex and whether a fatal error stopped collection.
    """
    counters: dict[int, TrafficCounter] = {}
    for spec in specs:
        try:
            walk = await session.walk(spec.oid)
        except SnmpUnsupportedOidError as exc:
            result.unsupported_oids.append(OidStatus(oid=spec.oid, name=spec.name, reason=exc.detail))
            continue
        except SnmpError as exc:
            result.errors.append(
                OperationError(
                    operation=f"walk {spec.name}", oid=spec.oid, status=exc.status, detail=exc.detail
                )
            )
            if exc.status in FATAL_STATUSES:
                return counters, True
            continue

        result.snmp_available = True
        if walk.truncated:
            result.truncated = True
            result.warnings.append(
                OperationWarning(
                    operation=f"walk {spec.name}",
                    oid=spec.oid,
                    detail=(
                        f"walk stopped after {len(walk.rows)} rows but more rows exist; "
                        "results are incomplete"
                    ),
                )
            )

        found = _counters_from_rows(spec, walk.rows)
        if not found:
            reason = (
                "agent returned no objects under this OID"
                if not walk.rows
                else "agent returned no usable counter values under this OID"
            )
            result.unsupported_oids.append(OidStatus(oid=spec.oid, name=spec.name, reason=reason))
            continue

        result.supported_oids.append(OidStatus(oid=spec.oid, name=spec.name))
        for index, counter in found.items():
            # Preferred counters are walked first, so a fallback only fills missing interfaces.
            counters.setdefault(index, counter)
    return counters, False


async def _collect_uptime(session: SnmpSession, result: TrafficCollectionResult) -> None:
    try:
        raw = await session.get(SYS_UPTIME_OID)
    except SnmpUnsupportedOidError as exc:
        result.snmp_available = True
        result.unsupported_oids.append(OidStatus(oid=SYS_UPTIME_OID, name="sysUpTime", reason=exc.detail))
        return
    except SnmpError as exc:
        result.errors.append(
            OperationError(
                operation="get sysUpTime", oid=SYS_UPTIME_OID, status=exc.status, detail=exc.detail
            )
        )
        return
    result.snmp_available = True
    result.supported_oids.append(OidStatus(oid=SYS_UPTIME_OID, name="sysUpTime"))
    result.sys_uptime_ticks = _to_non_negative_int(raw)


def _merge_counts(
    in_counters: dict[int, TrafficCounter], out_counters: dict[int, TrafficCounter]
) -> list[InterfaceTrafficCounters]:
    indexes = sorted(set(in_counters) | set(out_counters))
    return [
        InterfaceTrafficCounters(
            interface_index=index,
            in_octets=in_counters.get(index),
            out_octets=out_counters.get(index),
        )
        for index in indexes
    ]


def _capabilities(
    in_counters: dict[int, TrafficCounter], out_counters: dict[int, TrafficCounter]
) -> SnmpCapabilities:
    widths = {counter.width for counter in (*in_counters.values(), *out_counters.values())}
    return SnmpCapabilities(
        interface_traffic=bool(widths),
        per_device_traffic=False,  # IF-MIB counters describe interfaces, never single devices
        counter64=64 in widths,
        counter32_fallback=32 in widths,
        measurement_scope=MeasurementScope.INTERFACE,
    )


def to_traffic_samples(
    result: TrafficCollectionResult, *, timestamp: datetime | None = None
) -> list[TrafficSample]:
    """Convert collected counters into vendor-neutral samples, one per interface.

    ``timestamp`` defaults to the traffic result's collection time; the collector passes
    the overall snapshot time so samples and snapshot agree.
    """
    stamp = timestamp if timestamp is not None else result.collected_at
    samples: list[TrafficSample] = []
    for entry in result.counters:
        in_counter, out_counter = entry.in_octets, entry.out_octets
        samples.append(
            TrafficSample(
                scope=MeasurementScope.INTERFACE,
                target_id=f"interface:{entry.interface_index}",
                adapter=ADAPTER_SNMP_IF_MIB,
                source=SOURCE_IF_MIB,
                timestamp=stamp,
                in_octets=in_counter.value if in_counter else None,
                out_octets=out_counter.value if out_counter else None,
                in_counter_width=in_counter.width if in_counter else None,
                out_counter_width=out_counter.width if out_counter else None,
                in_counter_name=in_counter.name if in_counter else None,
                out_counter_name=out_counter.name if out_counter else None,
            )
        )
    return samples

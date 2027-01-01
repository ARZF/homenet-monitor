"""SNMP neighbour discovery from the IP-MIB tables.

Walks two standard tables on the configured router:

- ipNetToMediaTable (1.3.6.1.2.1.4.22, RFC 1213): IPv4 ARP table, still common on older agents
- ipNetToPhysicalTable (1.3.6.1.2.1.4.35.1, RFC 4293): unified neighbour table; only IPv4
  rows with a usable unicast Ethernet MAC become observations, IPv6 rows are skipped

Entries of type "invalid" and entries without a usable MAC are skipped. Tables or columns
the agent does not implement are reported as unsupported, never as an empty success.
A router neighbour table can be stale, so observations never claim a device is online.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any, NamedTuple

from app.core.config import SnmpSettings
from app.core.devices import (
    Confidence,
    DeviceObservation,
    DeviceSource,
    mac_from_octets,
    normalize_ipv4,
)

from .client import SnmpSession, WalkRow
from .errors import FATAL_STATUSES, SnmpError, SnmpUnsupportedOidError
from .models import (
    NeighborDiscoveryResult,
    NeighborTableResult,
    OidStatus,
    OperationError,
    OperationWarning,
)

# IP-MIB ipNetToMediaTable (1.3.6.1.2.1.4.22): deprecated but still common on older agents.
IP_NET_TO_MEDIA_TABLE = "1.3.6.1.2.1.4.22"
IP_NET_TO_MEDIA_PHYS_ADDRESS = "1.3.6.1.2.1.4.22.1.2"
IP_NET_TO_MEDIA_NET_ADDRESS = "1.3.6.1.2.1.4.22.1.3"
IP_NET_TO_MEDIA_TYPE = "1.3.6.1.2.1.4.22.1.4"

# IP-MIB ipNetToPhysicalTable (1.3.6.1.2.1.4.35.1): the RFC 4293 replacement.
IP_NET_TO_PHYSICAL_TABLE = "1.3.6.1.2.1.4.35.1"
IP_NET_TO_PHYSICAL_ADDR_TYPE = "1.3.6.1.2.1.4.35.1.2"
IP_NET_TO_PHYSICAL_NET_ADDRESS = "1.3.6.1.2.1.4.35.1.3"
IP_NET_TO_PHYSICAL_PHYS_ADDRESS = "1.3.6.1.2.1.4.35.1.4"
IP_NET_TO_PHYSICAL_TYPE = "1.3.6.1.2.1.4.35.1.6"

_NEIGHBOR_CONFIDENCE = Confidence.MEDIUM

# InetAddressType ipv4(1); IPv6 and other address families are not converted to devices here.
_INET_ADDR_TYPE_IPV4 = 1

# ipNetToMediaType: other(1), invalid(2), dynamic(3), static(4). invalid entries are skipped.
_MEDIA_TYPES = {1: "other", 2: "invalid", 3: "dynamic", 4: "static"}
# ipNetToPhysicalType: other(1), invalid(2), dynamic(3), static(4), local(5).
_PHYSICAL_TYPES = {1: "other", 2: "invalid", 3: "dynamic", 4: "static", 5: "local"}
_TYPE_INVALID = 2


class _Column(NamedTuple):
    name: str
    oid: str  # column OID; the row suffix identifies the table entry


class _Table(NamedTuple):
    source: DeviceSource
    table_name: str
    table_oid: str
    columns: tuple[_Column, ...]


_TABLES: tuple[_Table, ...] = (
    _Table(
        source=DeviceSource.SNMP_IP_NET_TO_MEDIA,
        table_name="ipNetToMediaTable",
        table_oid=IP_NET_TO_MEDIA_TABLE,
        columns=(
            _Column("ipNetToMediaPhysAddress", IP_NET_TO_MEDIA_PHYS_ADDRESS),
            _Column("ipNetToMediaNetAddress", IP_NET_TO_MEDIA_NET_ADDRESS),
            _Column("ipNetToMediaType", IP_NET_TO_MEDIA_TYPE),
        ),
    ),
    _Table(
        source=DeviceSource.SNMP_IP_NET_TO_PHYSICAL,
        table_name="ipNetToPhysicalTable",
        table_oid=IP_NET_TO_PHYSICAL_TABLE,
        columns=(
            _Column("ipNetToPhysicalNetAddressType", IP_NET_TO_PHYSICAL_ADDR_TYPE),
            _Column("ipNetToPhysicalNetAddress", IP_NET_TO_PHYSICAL_NET_ADDRESS),
            _Column("ipNetToPhysicalPhysAddress", IP_NET_TO_PHYSICAL_PHYS_ADDRESS),
            _Column("ipNetToPhysicalType", IP_NET_TO_PHYSICAL_TYPE),
        ),
    ),
)


# --- value conversion ------------------------------------------------------


def _to_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _to_mac(value: Any) -> str | None:
    try:
        raw = bytes(value)
    except (TypeError, ValueError):
        return None
    return mac_from_octets(raw)


def _to_ipv4(value: Any) -> str | None:
    try:
        raw = bytes(value)
    except (TypeError, ValueError):
        raw = b""
    if len(raw) == 4:  # binary IpAddress / InetAddress (IPv4)
        return normalize_ipv4(str(ipaddress.IPv4Address(raw)))
    pretty = getattr(value, "prettyPrint", None)
    return normalize_ipv4(pretty() if callable(pretty) else str(value))


# --- row joining and observation building ----------------------------------


def _values_by_suffix(columns: dict[str, list[WalkRow]], column: _Column) -> dict[str, Any]:
    prefix = column.oid + "."
    return {
        row.oid[len(prefix):]: row.value
        for row in columns.get(column.name, ())
        if row.oid.startswith(prefix)
    }


def _if_index(suffix: str) -> int | None:
    """ifIndex is the first index component of both tables; None for an unexpected suffix."""
    first = suffix.split(".", 1)[0]
    return int(first) if first.isdigit() else None


def _entry_type(types: dict[str, Any], suffix: str, names: dict[int, str]) -> tuple[bool, str | None]:
    """Return (is_invalid, type name) for an optional Type column value."""
    if suffix not in types:
        return False, None
    code = _to_int(types[suffix])
    if code is None:
        return False, None
    return code == _TYPE_INVALID, names.get(code)


def _media_observations(
    columns: dict[str, list[WalkRow]], timestamp: datetime
) -> list[DeviceObservation]:
    addresses = _values_by_suffix(columns, _Column("ipNetToMediaNetAddress", IP_NET_TO_MEDIA_NET_ADDRESS))
    macs = _values_by_suffix(columns, _Column("ipNetToMediaPhysAddress", IP_NET_TO_MEDIA_PHYS_ADDRESS))
    types = _values_by_suffix(columns, _Column("ipNetToMediaType", IP_NET_TO_MEDIA_TYPE))

    observations: list[DeviceObservation] = []
    for suffix in sorted(set(addresses) & set(macs)):
        if_index = _if_index(suffix)
        if if_index is None:
            continue
        ip_address = _to_ipv4(addresses[suffix])
        mac_address = _to_mac(macs[suffix])
        if ip_address is None or mac_address is None:
            continue
        is_invalid, entry_type = _entry_type(types, suffix, _MEDIA_TYPES)
        if is_invalid:
            continue
        observations.append(
            DeviceObservation(
                source=DeviceSource.SNMP_IP_NET_TO_MEDIA,
                ip_address=ip_address,
                mac_address=mac_address,
                confidence=_NEIGHBOR_CONFIDENCE,
                observed_at=timestamp,
                interface_index=if_index,
                entry_type=entry_type,
            )
        )
    return observations


def _physical_observations(
    columns: dict[str, list[WalkRow]], timestamp: datetime
) -> list[DeviceObservation]:
    addr_types = _values_by_suffix(
        columns, _Column("ipNetToPhysicalNetAddressType", IP_NET_TO_PHYSICAL_ADDR_TYPE)
    )
    addresses = _values_by_suffix(
        columns, _Column("ipNetToPhysicalNetAddress", IP_NET_TO_PHYSICAL_NET_ADDRESS)
    )
    macs = _values_by_suffix(
        columns, _Column("ipNetToPhysicalPhysAddress", IP_NET_TO_PHYSICAL_PHYS_ADDRESS)
    )
    types = _values_by_suffix(columns, _Column("ipNetToPhysicalType", IP_NET_TO_PHYSICAL_TYPE))

    observations: list[DeviceObservation] = []
    for suffix in sorted(set(addr_types) & set(addresses) & set(macs)):
        if_index = _if_index(suffix)
        if if_index is None:
            continue
        if _to_int(addr_types[suffix]) != _INET_ADDR_TYPE_IPV4:
            continue  # IPv6 and other address families are not converted here
        ip_address = _to_ipv4(addresses[suffix])
        mac_address = _to_mac(macs[suffix])
        if ip_address is None or mac_address is None:
            continue
        is_invalid, entry_type = _entry_type(types, suffix, _PHYSICAL_TYPES)
        if is_invalid:
            continue
        observations.append(
            DeviceObservation(
                source=DeviceSource.SNMP_IP_NET_TO_PHYSICAL,
                ip_address=ip_address,
                mac_address=mac_address,
                confidence=_NEIGHBOR_CONFIDENCE,
                observed_at=timestamp,
                interface_index=if_index,
                entry_type=entry_type,
            )
        )
    return observations


def _observations(
    table: _Table, columns: dict[str, list[WalkRow]], timestamp: datetime
) -> list[DeviceObservation]:
    if table.source is DeviceSource.SNMP_IP_NET_TO_MEDIA:
        return _media_observations(columns, timestamp)
    return _physical_observations(columns, timestamp)


# --- table walking ---------------------------------------------------------


async def discover_neighbors(settings: SnmpSettings) -> NeighborDiscoveryResult:
    """Walk the IP-MIB neighbour tables. SNMP-level failures become result fields."""
    result = NeighborDiscoveryResult(
        host=settings.host,
        port=settings.port,
        version=settings.version,
        collected_at=datetime.now(timezone.utc),
    )
    try:
        async with SnmpSession(settings) as session:
            fatal = False
            for table in _TABLES:
                if fatal:
                    result.tables.append(
                        NeighborTableResult(
                            source=table.source,
                            table_name=table.table_name,
                            table_oid=table.table_oid,
                            status="skipped",
                            detail="not attempted: an earlier SNMP request failed fatally; see errors",
                        )
                    )
                    continue
                table_result = await _walk_table(session, table, result)
                result.tables.append(table_result)
                if any(error.status in FATAL_STATUSES for error in table_result.errors):
                    fatal = True
    except SnmpError as exc:  # session could not be created (e.g. unsupported version)
        error = OperationError(operation="session", status=exc.status, detail=exc.detail)
        first, *rest = _TABLES
        result.tables = [
            NeighborTableResult(
                source=first.source,
                table_name=first.table_name,
                table_oid=first.table_oid,
                status="error",
                detail=exc.detail,
                errors=[error],
            ),
            *[
                NeighborTableResult(
                    source=table.source,
                    table_name=table.table_name,
                    table_oid=table.table_oid,
                    status="skipped",
                    detail="not attempted: the SNMP session could not be created",
                )
                for table in rest
            ],
        ]
    return result


async def _walk_table(
    session: SnmpSession, table: _Table, result: NeighborDiscoveryResult
) -> NeighborTableResult:
    columns: dict[str, list[WalkRow]] = {}
    supported: list[OidStatus] = []
    unsupported: list[OidStatus] = []
    errors: list[OperationError] = []
    warnings: list[OperationWarning] = []
    truncated = False
    fatal = False

    for column in table.columns:
        try:
            walk = await session.walk(column.oid)
        except SnmpUnsupportedOidError as exc:
            result.snmp_available = True
            unsupported.append(OidStatus(oid=column.oid, name=column.name, reason=exc.detail))
            continue
        except SnmpError as exc:
            errors.append(
                OperationError(
                    operation=f"walk {column.name}", oid=column.oid, status=exc.status, detail=exc.detail
                )
            )
            if exc.status in FATAL_STATUSES:
                fatal = True
                break
            continue

        result.snmp_available = True
        if walk.truncated:
            truncated = True
            warnings.append(
                OperationWarning(
                    operation=f"walk {column.name}",
                    oid=column.oid,
                    detail=(
                        f"walk stopped after {len(walk.rows)} rows but more rows exist; "
                        "results are incomplete"
                    ),
                )
            )
        if not walk.rows:
            unsupported.append(
                OidStatus(
                    oid=column.oid,
                    name=column.name,
                    reason="agent returned no objects under this OID",
                )
            )
            continue
        supported.append(OidStatus(oid=column.oid, name=column.name))
        columns[column.name] = list(walk.rows)

    observations = _observations(table, columns, result.collected_at)

    if fatal or errors:
        status = "error"
        detail = "; ".join(f"{error.operation}: {error.status.value}" for error in errors) or None
    elif observations:
        status, detail = "ok", None
    else:
        status = "unsupported"
        detail = f"{table.table_name} returned no usable entries (the agent may not implement it)"

    return NeighborTableResult(
        source=table.source,
        table_name=table.table_name,
        table_oid=table.table_oid,
        status=status,
        detail=detail,
        observations=observations,
        supported_oids=supported,
        unsupported_oids=unsupported,
        errors=errors,
        warnings=warnings,
        truncated=truncated,
    )

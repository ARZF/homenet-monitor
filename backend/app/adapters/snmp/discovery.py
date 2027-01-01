"""Vendor-neutral system and interface discovery over SNMP.

Only standard SNMPv2-MIB and IF-MIB objects are used. Missing objects are reported
individually; nothing is guessed, renamed or filled in. Pysnmp is not imported here:
this module works with the plain values returned by ``SnmpSession``.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from typing import Any

from app.core.config import SnmpSettings

from .client import SYS_DESCR_OID, SYS_UPTIME_OID, SnmpSession, WalkRow
from .errors import FATAL_STATUSES, SnmpError, SnmpUnsupportedOidError
from .models import (
    DiscoveryResult,
    InterfaceInfo,
    OidStatus,
    OperationError,
    OperationWarning,
    SystemInfo,
)

# (name, scalar instance OID) read with GET.
SYSTEM_OIDS: tuple[tuple[str, str], ...] = (
    ("sysDescr", SYS_DESCR_OID),
    ("sysObjectID", "1.3.6.1.2.1.1.2.0"),
    ("sysUpTime", SYS_UPTIME_OID),
    ("sysName", "1.3.6.1.2.1.1.5.0"),
)

# (column name, column OID) walked with GETNEXT (v1) / GETBULK (v2c); the row suffix is ifIndex.
INTERFACE_COLUMNS: tuple[tuple[str, str], ...] = (
    ("ifDescr", "1.3.6.1.2.1.2.2.1.2"),
    ("ifType", "1.3.6.1.2.1.2.2.1.3"),
    ("ifPhysAddress", "1.3.6.1.2.1.2.2.1.6"),
    ("ifAdminStatus", "1.3.6.1.2.1.2.2.1.7"),
    ("ifOperStatus", "1.3.6.1.2.1.2.2.1.8"),
    ("ifName", "1.3.6.1.2.1.31.1.1.1.1"),
)

_COLUMN_OIDS = dict(INTERFACE_COLUMNS)


def _to_text(value: Any) -> str | None:
    # prettyPrint keeps non-printable octets as 0x... hex instead of raw control bytes.
    pretty = getattr(value, "prettyPrint", None)
    if callable(pretty):
        return pretty()
    return str(value) if isinstance(value, str) else None


def _to_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _to_oid(value: Any) -> str | None:
    text = str(value)
    if text and all(part.isdigit() for part in text.split(".")):
        return text
    return None


def _to_mac(value: Any) -> str | None:
    try:
        raw = bytes(value)
    except (TypeError, ValueError):
        return None
    if not raw:
        return None
    return ":".join(f"{octet:02x}" for octet in raw)


# Field name on the model plus converter for each OID/column name.
_SYSTEM_FIELDS: dict[str, tuple[str, Callable[[Any], Any]]] = {
    "sysDescr": ("sys_descr", _to_text),
    "sysObjectID": ("sys_object_id", _to_oid),
    "sysUpTime": ("sys_uptime_ticks", _to_int),
    "sysName": ("sys_name", _to_text),
}

_INTERFACE_FIELDS: dict[str, tuple[str, Callable[[Any], Any]]] = {
    "ifDescr": ("if_descr", _to_text),
    "ifName": ("if_name", _to_text),
    "ifPhysAddress": ("if_phys_address", _to_mac),
    "ifType": ("if_type", _to_int),
    "ifAdminStatus": ("if_admin_status", _to_int),
    "ifOperStatus": ("if_oper_status", _to_int),
}


async def discover(settings: SnmpSettings) -> DiscoveryResult:
    """Collect system and interface information. SNMP-level failures become result fields."""
    result = DiscoveryResult(
        host=settings.host,
        port=settings.port,
        version=settings.version,
        collected_at=datetime.now(timezone.utc),
    )
    try:
        async with SnmpSession(settings) as session:
            if not await _collect_system(session, result):
                await _collect_interfaces(session, result)
    except SnmpError as exc:  # session could not be created (e.g. unsupported version)
        result.errors.append(OperationError(operation="session", status=exc.status, detail=exc.detail))
    return result


async def _collect_system(session: SnmpSession, result: DiscoveryResult) -> bool:
    """Fill system info. Returns True when the agent is unreachable and discovery must stop."""
    system = SystemInfo()
    collected_any = False

    for name, oid in SYSTEM_OIDS:
        try:
            raw = await session.get(oid)
        except SnmpUnsupportedOidError as exc:
            # An explicit agent answer (noSuchName / NoSuchObject): it is reachable, OID is not.
            result.snmp_available = True
            result.unsupported_oids.append(OidStatus(oid=oid, name=name, reason=exc.detail))
            continue
        except SnmpError as exc:
            result.errors.append(
                OperationError(operation=f"get {name}", oid=oid, status=exc.status, detail=exc.detail)
            )
            if exc.status in FATAL_STATUSES:
                return True
            continue

        result.snmp_available = True
        result.supported_oids.append(OidStatus(oid=oid, name=name))
        attr, convert = _SYSTEM_FIELDS[name]
        value = convert(raw)
        if value is not None:
            setattr(system, attr, value)
            collected_any = True

    if collected_any:
        result.system = system
    return False


async def _collect_interfaces(session: SnmpSession, result: DiscoveryResult) -> None:
    columns: dict[str, list[WalkRow]] = {}

    for name, oid in INTERFACE_COLUMNS:
        try:
            walk = await session.walk(oid)
        except SnmpUnsupportedOidError as exc:
            result.unsupported_oids.append(OidStatus(oid=oid, name=name, reason=exc.detail))
            continue
        except SnmpError as exc:
            result.errors.append(
                OperationError(operation=f"walk {name}", oid=oid, status=exc.status, detail=exc.detail)
            )
            if exc.status in FATAL_STATUSES:
                break  # keep whatever earlier columns already provided
            continue

        result.snmp_available = True
        if walk.truncated:
            result.truncated = True
            result.warnings.append(
                OperationWarning(
                    operation=f"walk {name}",
                    oid=oid,
                    detail=(
                        f"walk stopped after {len(walk.rows)} rows but more rows exist; "
                        "results are incomplete"
                    ),
                )
            )
        if not walk.rows:
            # An empty walk cannot be told apart from an unimplemented column.
            result.unsupported_oids.append(
                OidStatus(oid=oid, name=name, reason="agent returned no objects under this OID")
            )
            continue

        result.supported_oids.append(OidStatus(oid=oid, name=name))
        columns[name] = walk.rows

    result.interfaces = _build_interfaces(columns)


def _build_interfaces(columns: dict[str, Sequence[WalkRow]]) -> list[InterfaceInfo]:
    """Join walked columns into interfaces keyed by the original ifIndex suffix."""
    by_index: dict[int, dict[str, Any]] = {}

    for name, rows in columns.items():
        column_prefix = _COLUMN_OIDS[name] + "."
        attr, convert = _INTERFACE_FIELDS[name]
        for row in rows:
            # SnmpSession.walk already filters by subtree; re-check so joining is always safe.
            if not row.oid.startswith(column_prefix):
                continue
            suffix = row.oid[len(column_prefix):]
            if not suffix.isdigit():
                continue  # ifTable rows are indexed by a single integer ifIndex
            fields = by_index.setdefault(int(suffix), {})
            value = convert(row.value)
            if value is not None:
                fields[attr] = value

    return [InterfaceInfo(index=index, **fields) for index, fields in sorted(by_index.items())]

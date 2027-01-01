"""Minimal async SNMP client (pysnmp 7.1.x), walk layer and connectivity health check.

Only read-only operations are implemented here: GET and subtree walks. All pysnmp
usage is confined to this module so the rest of the application never depends on
pysnmp types.

SNMPv1/v2c authenticate with a shared community string that agents usually cannot
verify: a silent agent is reported as a timeout, never as a proven wrong community.
"""

from __future__ import annotations

import asyncio
from contextlib import aclosing
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel
from pysnmp.error import PySnmpError
from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    bulk_walk_cmd,
    get_cmd,
    walk_cmd,
)
from pysnmp.proto.rfc1905 import EndOfMibView, NoSuchInstance, NoSuchObject

from app.core.config import SnmpSettings

from .errors import (
    HealthStatus,
    SnmpAuthenticationError,
    SnmpError,
    SnmpNetworkError,
    SnmpProtocolError,
    SnmpTimeoutError,
    SnmpUnsupportedOidError,
    SnmpUnsupportedVersionError,
)

# SNMPv2-MIB::sysDescr.0 — the standard identity probe, implemented by essentially all agents.
SYS_DESCR_OID = "1.3.6.1.2.1.1.1.0"
# SNMPv2-MIB::sysUpTime.0 (TimeTicks); going backwards between readings indicates a reboot.
SYS_UPTIME_OID = "1.3.6.1.2.1.1.3.0"

# pysnmp message-processing model numbers; v3 would be UsmUserData and is not implemented.
_MP_MODEL_BY_VERSION = {"1": 0, "2c": 1}

# Transport-level exceptions that mean "the SNMP exchange itself failed".
_TRANSPORT_ERRORS = (PySnmpError, OSError, asyncio.TimeoutError)

# pysnmp errorIndication class names grouped by how they must be reported.
_TIMEOUT_INDICATIONS = {"RequestTimedOut"}
_AUTHENTICATION_INDICATIONS = {
    "AuthenticationFailure",
    "AuthenticationError",
    "UnknownCommunityName",
    "UnknownSecurityName",
    "WrongDigest",
    "DecryptionError",
    "EncryptionError",
    "UnsupportedSecurityLevel",
    "UnsupportedAuthProtocol",
}
_VERSION_INDICATIONS = {
    "UnsupportedMsgProcessingModel",
    "UnsupportedSecurityModel",
    "UnsupportedPDUtype",
}

# RFC 1905 error-status codes, for readable diagnostics.
_ERROR_STATUS_NAMES = {
    1: "tooBig",
    2: "noSuchName",
    3: "badValue",
    4: "readOnly",
    5: "genErr",
    6: "noAccess",
    7: "wrongType",
    8: "wrongLength",
    9: "wrongEncoding",
    10: "wrongValue",
    11: "noCreation",
    12: "inconsistentValue",
    13: "resourceUnavailable",
    14: "commitFailed",
    15: "undoFailed",
    16: "authorizationError",
    17: "notWritable",
    18: "inconsistentName",
}

# Values a v2c agent returns for an object it does not implement.
_NOT_FOUND_VALUES = (NoSuchObject, NoSuchInstance, EndOfMibView)


@dataclass(frozen=True)
class _RawResponse:
    """pysnmp's GET result, normalized to plain Python types."""

    error_indication: Any | None
    error_status: int
    error_index: int
    var_binds: tuple[Any, ...]


@dataclass(frozen=True)
class WalkRow:
    """One walked object: numeric dotted OID and its raw pyasn1 value."""

    oid: str
    value: Any


@dataclass(frozen=True)
class WalkResult:
    """Rows collected by a walk; ``truncated`` is True when the row cap stopped it early."""

    rows: tuple[WalkRow, ...]
    truncated: bool = False


class HealthCheckResult(BaseModel):
    status: HealthStatus
    host: str
    port: int
    version: str
    sys_descr: str | None = None
    detail: str | None = None


def _mp_model(version: str) -> int:
    try:
        return _MP_MODEL_BY_VERSION[version]
    except KeyError:
        supported = ", ".join(_MP_MODEL_BY_VERSION)
        raise SnmpUnsupportedVersionError(
            f"SNMP version {version!r} is not supported; supported versions: {supported}"
        ) from None


def _classify_indication(indication: Any) -> SnmpError | None:
    """Map a pysnmp errorIndication to a typed error, or None when there is none."""
    if indication is None:
        return None

    name = type(indication).__name__
    if name in _TIMEOUT_INDICATIONS:
        return SnmpTimeoutError(
            "no SNMP response received before timeout; for SNMPv1/v2c a timeout cannot "
            "distinguish a wrong community string from SNMP being disabled, a firewall/ACL "
            "drop, or an unreachable host"
        )
    if name in _AUTHENTICATION_INDICATIONS:
        return SnmpAuthenticationError(
            f"agent rejected the request as unauthenticated ({name}: {indication})"
        )
    if name in _VERSION_INDICATIONS:
        return SnmpUnsupportedVersionError(
            f"agent rejected the SNMP version ({name}: {indication})"
        )
    return SnmpProtocolError(f"SNMP protocol error ({name}: {indication})")


def _error_status_name(code: int) -> str:
    return _ERROR_STATUS_NAMES.get(code, "unknown")


def _error_status_error(code: int, index: int) -> SnmpError:
    """Map a non-zero SNMP error-status to a typed error."""
    detail = f"agent returned error-status {_error_status_name(code)}({code}) at index {index}"
    if code == 2:  # noSuchName: how SNMPv1 reports an unknown OID
        return SnmpUnsupportedOidError(detail)
    if code == 16:  # authorizationError: agent explicitly refused access
        return SnmpAuthenticationError(detail)
    return SnmpProtocolError(detail)


def _extract_value(response: _RawResponse) -> Any:
    """Validate a raw GET response and return the first varbind value, or raise SnmpError."""
    error = _classify_indication(response.error_indication)
    if error is not None:
        raise error

    if response.error_status:
        raise _error_status_error(response.error_status, response.error_index)

    if not response.var_binds:
        raise SnmpProtocolError("agent returned an empty response")

    value = response.var_binds[0][1]
    if isinstance(value, _NOT_FOUND_VALUES):
        raise SnmpUnsupportedOidError(f"agent reports the OID is not available: {value.prettyPrint()}")
    return value


class SnmpSession:
    """Async SNMP session reusing one engine and one transport target across operations.

    Use ``async with SnmpSession(settings) as session:`` so the engine is always closed.
    One session is not safe for concurrent operations on the same engine.
    """

    def __init__(self, settings: SnmpSettings) -> None:
        # Raises SnmpUnsupportedVersionError before any engine or socket is created.
        self._mp_model = _mp_model(settings.version)
        self._settings = settings
        self._engine = SnmpEngine()
        self._auth = CommunityData(settings.community.get_secret_value(), mpModel=self._mp_model)
        self._target: UdpTransportTarget | None = None
        self._closed = False

    async def __aenter__(self) -> SnmpSession:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        if not self._closed:
            self._engine.close_dispatcher()
            self._closed = True

    async def _ensure_target(self) -> UdpTransportTarget:
        if self._closed:
            raise SnmpProtocolError("SNMP session is closed")
        if self._target is None:
            try:
                self._target = await UdpTransportTarget.create(
                    (self._settings.host, self._settings.port),
                    timeout=self._settings.timeout,
                    retries=self._settings.retries,
                )
            except _TRANSPORT_ERRORS as exc:
                raise SnmpNetworkError(f"SNMP transport failure: {exc}") from exc
        return self._target

    async def get_raw(self, oid: str) -> _RawResponse:
        """GET one OID and return the raw response; raises SnmpNetworkError on transport failure."""
        target = await self._ensure_target()
        try:
            error_indication, error_status, error_index, var_binds = await get_cmd(
                self._engine,
                self._auth,
                target,
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
            )
        except _TRANSPORT_ERRORS as exc:
            raise SnmpNetworkError(f"SNMP transport failure: {exc}") from exc
        return _RawResponse(
            error_indication=error_indication,
            error_status=int(error_status or 0),
            error_index=int(error_index or 0),
            var_binds=tuple(var_binds),
        )

    async def get(self, oid: str) -> Any:
        """GET one OID and return its raw pyasn1 value. Raises an SnmpError subclass on failure."""
        return _extract_value(await self.get_raw(oid))

    async def walk(
        self, oid: str, *, max_repetitions: int = 10, max_rows: int = 1000
    ) -> WalkResult:
        """Walk the subtree rooted at ``oid`` and return the rows the agent reports.

        SNMPv1 has no GETBULK, so it uses GETNEXT; SNMPv2c uses GETBULK. Rows outside the
        requested subtree and end-of-MIB markers end the walk and are never returned.

        At most ``max_rows`` rows are collected. If the agent has more rows than that,
        the walk stops and ``WalkResult.truncated`` is True, so callers never mistake
        incomplete data for a complete table.
        """
        try:
            prefix = tuple(int(part) for part in oid.strip(".").split("."))
        except ValueError:
            raise SnmpProtocolError(f"walk requires a numeric OID, got {oid!r}") from None
        target = await self._ensure_target()

        request = ObjectType(ObjectIdentity(oid))
        options = {"lexicographicMode": False}
        if self._mp_model == 0:
            stream = walk_cmd(self._engine, self._auth, target, ContextData(), request, **options)
        else:
            stream = bulk_walk_cmd(
                self._engine,
                self._auth,
                target,
                ContextData(),
                0,
                max_repetitions,
                request,
                **options,
            )

        rows: list[WalkRow] = []
        try:
            async with aclosing(stream):
                async for error_indication, error_status, error_index, var_binds in stream:
                    error = _classify_indication(error_indication)
                    if error is not None:
                        raise error
                    if error_status:
                        if int(error_status) == 2:  # SNMPv1 noSuchName: end of the walkable table
                            break
                        raise _error_status_error(int(error_status), int(error_index or 0))
                    for varbind in var_binds:
                        row_oid = tuple(varbind[0])
                        if row_oid[: len(prefix)] != prefix or len(row_oid) <= len(prefix):
                            return WalkResult(rows=tuple(rows))  # left the requested subtree
                        value = varbind[1]
                        if isinstance(value, _NOT_FOUND_VALUES):
                            return WalkResult(rows=tuple(rows))  # end-of-MIB / not available
                        if len(rows) >= max_rows:
                            # One more real row exists beyond the cap: the table is incomplete.
                            return WalkResult(rows=tuple(rows), truncated=True)
                        rows.append(WalkRow(oid=".".join(str(part) for part in row_oid), value=value))
        except _TRANSPORT_ERRORS as exc:
            raise SnmpNetworkError(f"SNMP transport failure: {exc}") from exc
        return WalkResult(rows=tuple(rows))


async def _raw_get(settings: SnmpSettings, oid: str) -> _RawResponse:
    """Perform one GET with a short-lived session (used by health_check)."""
    async with SnmpSession(settings) as session:
        return await session.get_raw(oid)


async def snmp_get(settings: SnmpSettings, oid: str) -> str:
    """GET one OID and return its value as text. Raises an SnmpError subclass on failure."""
    response = await _raw_get(settings, oid)
    return str(_extract_value(response))


async def health_check(settings: SnmpSettings) -> HealthCheckResult:
    """Probe the agent with sysDescr.0. SNMP-level failures are reported, not raised."""
    context = {"host": settings.host, "port": settings.port, "version": settings.version}
    try:
        sys_descr = await snmp_get(settings, SYS_DESCR_OID)
    except SnmpError as exc:
        return HealthCheckResult(status=exc.status, detail=exc.detail, **context)
    return HealthCheckResult(status=HealthStatus.OK, sys_descr=sys_descr, **context)

"""Typed SNMP failures. Each exception maps to exactly one health status."""

from __future__ import annotations

from enum import Enum


class HealthStatus(str, Enum):
    OK = "ok"
    TIMEOUT = "timeout"
    AUTHENTICATION_FAILED = "authentication_failed"
    UNSUPPORTED_VERSION = "unsupported_version"
    UNSUPPORTED_OID = "unsupported_oid"
    PROTOCOL_ERROR = "protocol_error"
    NETWORK_ERROR = "network_error"


class SnmpError(Exception):
    """Base class for SNMP failures. Messages never contain credentials."""

    status: HealthStatus = HealthStatus.PROTOCOL_ERROR

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class SnmpTimeoutError(SnmpError):
    status = HealthStatus.TIMEOUT


class SnmpAuthenticationError(SnmpError):
    status = HealthStatus.AUTHENTICATION_FAILED


class SnmpUnsupportedVersionError(SnmpError):
    status = HealthStatus.UNSUPPORTED_VERSION


class SnmpUnsupportedOidError(SnmpError):
    status = HealthStatus.UNSUPPORTED_OID


class SnmpProtocolError(SnmpError):
    status = HealthStatus.PROTOCOL_ERROR


class SnmpNetworkError(SnmpError):
    status = HealthStatus.NETWORK_ERROR


# Failures after which talking to the agent any further is pointless.
FATAL_STATUSES = frozenset(
    {
        HealthStatus.TIMEOUT,
        HealthStatus.NETWORK_ERROR,
        HealthStatus.AUTHENTICATION_FAILED,
        HealthStatus.UNSUPPORTED_VERSION,
    }
)

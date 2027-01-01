"""Synthetic IPFIX v10 message builder for tests (RFC 7011 wire format, no dependencies).

Only used by tests: builds Template Sets, Options Template Sets, Template Withdrawals,
Data Sets and full messages byte-for-byte so the parser can be exercised without an exporter.
"""

from __future__ import annotations

import ipaddress
import struct

VERSION = 10
TEMPLATE_SET_ID = 2
OPTIONS_TEMPLATE_SET_ID = 3
HEADER_LEN = 16
DEFAULT_EXPORT_TIME = 1_767_268_800  # 2026-01-01T12:00:00Z


def _set(set_id: int, payload: bytes) -> bytes:
    return struct.pack("!HH", set_id, 4 + len(payload)) + payload


def field_specifier(ie_id: int, length: int, enterprise: int | None = None) -> bytes:
    spec = ie_id & 0x7FFF
    if enterprise is not None:
        return struct.pack("!HHI", spec | 0x8000, length, enterprise)
    return struct.pack("!HH", spec, length)


def template_set(template_id: int, fields, *, padding: bytes = b"") -> bytes:
    """fields: iterable of (ie_id, length) or (ie_id, length, enterprise)."""
    body = struct.pack("!HH", template_id, len(fields))
    for item in fields:
        ie_id, length = item[0], item[1]
        enterprise = item[2] if len(item) > 2 else None
        body += field_specifier(ie_id, length, enterprise)
    return _set(TEMPLATE_SET_ID, body + padding)


def options_template_set(
    template_id: int, fields, *, scope_field_count: int, padding: bytes = b""
) -> bytes:
    body = struct.pack("!HHH", template_id, len(fields), scope_field_count)
    for item in fields:
        ie_id, length = item[0], item[1]
        enterprise = item[2] if len(item) > 2 else None
        body += field_specifier(ie_id, length, enterprise)
    return _set(OPTIONS_TEMPLATE_SET_ID, body + padding)


def withdrawal_set(template_ids, *, set_id: int = TEMPLATE_SET_ID) -> bytes:
    body = b"".join(struct.pack("!HH", template_id, 0) for template_id in template_ids)
    return _set(set_id, body)


def data_set(template_id: int, *records: bytes, padding: bytes = b"") -> bytes:
    return _set(template_id, b"".join(records) + padding)


def record(*field_values: bytes) -> bytes:
    return b"".join(field_values)


def uint(value: int, length: int = 4) -> bytes:
    return value.to_bytes(length, "big")


def var_bytes(data: bytes) -> bytes:
    """Variable-length Information Element value (RFC 7011 section 7)."""
    if len(data) < 255:
        return bytes([len(data)]) + data
    return b"\xff" + struct.pack("!H", len(data)) + data


def ipv4(text: str) -> bytes:
    return ipaddress.IPv4Address(text).packed


def ipv6(text: str) -> bytes:
    return ipaddress.IPv6Address(text).packed


def message(
    *sets: bytes,
    sequence_number: int = 0,
    observation_domain_id: int = 0,
    export_time: int = DEFAULT_EXPORT_TIME,
    version: int = VERSION,
    length: int | None = None,
) -> bytes:
    body = b"".join(sets)
    total = HEADER_LEN + len(body)
    declared = total if length is None else length
    header = struct.pack("!HHIII", version, declared, export_time, sequence_number, observation_domain_id)
    return header + body

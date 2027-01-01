"""IPFIX v10 parser tests using synthetic datagrams only (no socket, no exporter)."""

from __future__ import annotations

import struct
from datetime import datetime, timedelta, timezone

import pytest

from app.adapters.flow.ipfix import (
    DatagramResult,
    ExporterKey,
    IpfixParser,
    SamplingEvidence,
    SamplingIndicators,
    classify_sampling,
)
from tests import ipfix_builder as b

NOW = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
ADDR = "192.0.2.10"
PORT = 4739
# octetDeltaCount(8), sourceIPv4Address, destinationIPv4Address
FLOW_FIELDS = [(1, 8), (8, 4), (12, 4)]


def _feed(
    parser: IpfixParser,
    data: bytes,
    *,
    address: str = ADDR,
    port: int = PORT,
    now: datetime = NOW,
) -> DatagramResult:
    return parser.handle_datagram(data, address=address, port=port, now=now)


def _flow_record(
    octets: int = 1000,
    src: str = "192.168.1.10",
    dst: str = "203.0.113.20",
    width: int = 8,
) -> bytes:
    return b.record(b.uint(octets, width), b.ipv4(src), b.ipv4(dst))


def _codes(result: DatagramResult) -> list[str]:
    return [diagnostic.code for diagnostic in result.diagnostics]


def _raw_set(set_id: int, payload: bytes) -> bytes:
    return struct.pack("!HH", set_id, 4 + len(payload)) + payload


def _raw_message(body: bytes, *, sequence_number: int = 0, export_time: int = b.DEFAULT_EXPORT_TIME) -> bytes:
    return struct.pack("!HHIII", 10, 16 + len(body), export_time, sequence_number, 0) + body


# --- parsing: valid messages -----------------------------------------------


def test_valid_message_header_and_template_set():
    parser = IpfixParser()

    result = _feed(parser, b.message(b.template_set(256, FLOW_FIELDS)))

    assert result.accepted is True
    assert result.records == ()
    assert result.diagnostics == ()
    assert parser.exporter_count == 1
    assert parser.template_ids(ExporterKey(ADDR, PORT, 0)) == [256]


def test_template_and_data_in_one_message_decodes_flow_record():
    parser = IpfixParser()
    data = b.message(b.template_set(256, FLOW_FIELDS), b.data_set(256, _flow_record(octets=1000)))

    result = _feed(parser, data)

    assert result.accepted is True
    assert result.diagnostics == ()
    assert len(result.records) == 1
    record = result.records[0]
    assert record.exporter == ExporterKey(ADDR, PORT, 0)
    assert record.template_id == 256
    assert record.source_ipv4 == "192.168.1.10"
    assert record.destination_ipv4 == "203.0.113.20"
    assert record.octets == 1000
    assert record.octets_counter == "octetDeltaCount"
    assert record.source_ipv6 is None and record.destination_ipv6 is None
    assert record.source_port is None and record.destination_port is None
    assert record.protocol is None and record.packets is None
    assert record.flow_start is None and record.flow_end is None


def test_data_set_may_arrive_in_a_later_message():
    parser = IpfixParser()

    first = _feed(parser, b.message(b.template_set(256, FLOW_FIELDS)))
    second = _feed(parser, b.message(b.data_set(256, _flow_record(octets=1234))))

    assert first.records == ()
    assert second.diagnostics == ()
    assert [record.octets for record in second.records] == [1234]


def test_all_supported_information_elements_are_decoded():
    fields = [
        (1, 8),  # octetDeltaCount
        (2, 8),  # packetDeltaCount
        (4, 1),  # protocolIdentifier
        (7, 2),  # sourceTransportPort
        (8, 4),  # sourceIPv4Address
        (11, 2),  # destinationTransportPort
        (12, 4),  # destinationIPv4Address
        (27, 16),  # sourceIPv6Address
        (28, 16),  # destinationIPv6Address
        (85, 8),  # octetTotalCount
        (86, 8),  # packetTotalCount
        (150, 4),  # flowStartSeconds (older than the millisecond values: milliseconds win)
        (151, 4),  # flowEndSeconds
        (152, 8),  # flowStartMilliseconds
        (153, 8),  # flowEndMilliseconds
    ]
    start_ms = 1767268800123  # 2026-01-01T12:00:00.123Z
    end_ms = 1767268805000
    values = b.record(
        b.uint(1_500_000, 8),
        b.uint(1234, 8),
        b.uint(6, 1),
        b.uint(54321, 2),
        b.ipv4("192.168.1.10"),
        b.uint(443, 2),
        b.ipv4("203.0.113.20"),
        b.ipv6("2001:db8::1"),
        b.ipv6("2001:db8::2"),
        b.uint(9_999_999, 8),
        b.uint(4321, 8),
        b.uint(1767268700, 4),
        b.uint(1767268799, 4),
        b.uint(start_ms, 8),
        b.uint(end_ms, 8),
    )
    data = b.message(b.template_set(256, fields), b.data_set(256, values))

    result = _feed(IpfixParser(), data)

    assert result.diagnostics == ()
    record = result.records[0]
    assert record.octets == 1_500_000
    assert record.octets_counter == "octetDeltaCount"
    assert record.packets == 1234
    assert record.protocol == 6
    assert record.source_port == 54321
    assert record.destination_port == 443
    assert record.source_ipv4 == "192.168.1.10"
    assert record.destination_ipv4 == "203.0.113.20"
    assert record.source_ipv6 == "2001:db8::1"
    assert record.destination_ipv6 == "2001:db8::2"
    assert record.flow_start == datetime(2026, 1, 1, 12, 0, 0, 123000, tzinfo=timezone.utc)
    assert record.flow_end == datetime(2026, 1, 1, 12, 0, 5, tzinfo=timezone.utc)


def test_seconds_timestamps_are_used_when_milliseconds_are_absent():
    fields = [(1, 8), (8, 4), (12, 4), (150, 4), (151, 4)]
    values = b.record(
        b.uint(500, 8),
        b.ipv4("192.168.1.10"),
        b.ipv4("203.0.113.20"),
        b.uint(1767268800, 4),
        b.uint(1767268805, 4),
    )

    record = _feed(IpfixParser(), b.message(b.template_set(256, fields), b.data_set(256, values))).records[0]

    assert record.flow_start == datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    assert record.flow_end == datetime(2026, 1, 1, 12, 0, 5, tzinfo=timezone.utc)


def test_multiple_sets_records_and_ie_orderings_in_one_message():
    reversed_fields = [(12, 4), (8, 4), (1, 4)]  # different order and a reduced-size (4-octet) counter
    data = b.message(
        b.template_set(257, reversed_fields),
        b.template_set(256, FLOW_FIELDS),
        b.data_set(256, _flow_record(100), _flow_record(200), _flow_record(300)),
        b.data_set(
            257,
            b.record(b.ipv4("203.0.113.9"), b.ipv4("192.168.1.11"), b.uint(400, 4)),
            b.record(b.ipv4("203.0.113.10"), b.ipv4("192.168.1.12"), b.uint(500, 4)),
        ),
    )

    result = _feed(IpfixParser(), data)

    assert result.accepted is True
    assert result.diagnostics == ()
    assert [(r.template_id, r.octets) for r in result.records] == [
        (256, 100),
        (256, 200),
        (256, 300),
        (257, 400),
        (257, 500),
    ]
    fourth = result.records[3]
    assert (fourth.source_ipv4, fourth.destination_ipv4, fourth.octets, fourth.octets_counter) == (
        "192.168.1.11",
        "203.0.113.9",
        400,
        "octetDeltaCount",
    )


def test_unknown_and_enterprise_specific_information_elements_are_skipped():
    fields = [
        (5000, 3),  # unknown standard IE
        (1, 8),  # octetDeltaCount
        (8, 4, 1234),  # enterprise-specific IE 8 (enterprise 1234): not sourceIPv4Address
        (12, 4),  # destinationIPv4Address
        (85, 8),  # octetTotalCount
        (9999, 4, 4321),  # unknown enterprise IE
    ]
    values = b.record(
        b"abc",
        b.uint(777, 8),
        b"ENTR",
        b.ipv4("203.0.113.20"),
        b.uint(5000, 8),
        b"XXXX",
    )

    result = _feed(IpfixParser(), b.message(b.template_set(256, fields), b.data_set(256, values)))

    assert result.diagnostics == ()
    record = result.records[0]
    assert record.source_ipv4 is None  # the enterprise IE 8 must not be decoded as a standard IE
    assert record.destination_ipv4 == "203.0.113.20"
    assert record.octets == 777  # delta preferred over total, never summed
    assert record.octets_counter == "octetDeltaCount"


def test_variable_length_information_elements():
    fields = [(9990, 65535), (1, 8), (8, 4), (12, 4), (9991, 65535)]
    values = b.record(
        b.var_bytes(b"hello"),  # short form: 1-octet length
        b.uint(1234, 8),
        b.ipv4("192.168.1.10"),
        b.ipv4("203.0.113.20"),
        b.var_bytes(b"y" * 300),  # long form: 0xFF + 2-octet length
    )
    second = b.record(
        b.var_bytes(b"z" * 255),  # 255 octets still use the long form
        b.uint(4321, 8),
        b.ipv4("192.168.1.11"),
        b.ipv4("203.0.113.21"),
        b.var_bytes(b""),  # zero-length variable field is legal
    )

    result = _feed(
        IpfixParser(),
        b.message(b.template_set(256, fields), b.data_set(256, values, second)),
    )

    assert result.diagnostics == ()
    assert [(r.octets, r.source_ipv4, r.destination_ipv4) for r in result.records] == [
        (1234, "192.168.1.10", "203.0.113.20"),
        (4321, "192.168.1.11", "203.0.113.21"),
    ]


def test_ipv4_and_ipv6_records_are_decoded():
    ipv6_fields = [(1, 8), (27, 16), (28, 16)]
    ipv6_record = b.record(
        b.uint(900, 8), b.ipv6("2001:db8::1"), b.ipv6("2001:db8::2")
    )
    data = b.message(
        b.template_set(256, FLOW_FIELDS),
        b.template_set(257, ipv6_fields),
        b.data_set(256, _flow_record(octets=100)),
        b.data_set(257, ipv6_record),
    )

    result = _feed(IpfixParser(), data)

    assert result.diagnostics == ()
    ipv4_record, v6_record = result.records
    assert (ipv4_record.source_ipv4, ipv4_record.destination_ipv4) == ("192.168.1.10", "203.0.113.20")
    assert ipv4_record.source_ipv6 is None and ipv4_record.destination_ipv6 is None
    assert v6_record.source_ipv4 is None and v6_record.destination_ipv4 is None
    assert (v6_record.source_ipv6, v6_record.destination_ipv6) == ("2001:db8::1", "2001:db8::2")
    assert v6_record.octets == 900


def test_data_set_zero_padding_is_accepted_and_non_zero_tail_is_rejected():
    parser = IpfixParser()
    template = b.template_set(256, FLOW_FIELDS)
    record = _flow_record(octets=100)

    padded = _feed(parser, b.message(template, b.data_set(256, record, padding=b"\x00\x00")))
    assert padded.diagnostics == ()
    assert [r.octets for r in padded.records] == [100]

    dirty = _feed(
        parser,
        b.message(
            template,
            b.data_set(256, record, padding=b"\x00\x01"),
            sequence_number=1,  # one Data Record was sent in the previous message
            export_time=b.DEFAULT_EXPORT_TIME + 1,
        ),
    )
    assert _codes(dirty) == ["malformed_data_set"]
    assert dirty.records == ()  # the records of a malformed set are discarded


# --- parsing: invalid input ------------------------------------------------


@pytest.mark.parametrize("version", [0, 9, 11, 0xFFFF])
def test_invalid_version_is_rejected_without_side_effects(version):
    parser = IpfixParser()
    data = b.message(b.template_set(256, FLOW_FIELDS), version=version)

    result = _feed(parser, data)

    assert result.accepted is False
    assert result.records == ()
    assert _codes(result) == ["invalid_version"]
    assert parser.exporter_count == 0


@pytest.mark.parametrize("length", [0, 15, 16, 999])
def test_invalid_message_length_is_rejected(length):
    parser = IpfixParser()
    data = b.message(b.template_set(256, FLOW_FIELDS), length=length)

    result = _feed(parser, data)

    assert result.accepted is False
    assert _codes(result) == ["invalid_message_length"]
    assert parser.exporter_count == 0


def test_datagram_shorter_than_declared_length_is_rejected():
    parser = IpfixParser()
    data = b.message(b.template_set(256, FLOW_FIELDS))[:-3]

    result = _feed(parser, data)

    assert result.accepted is False
    assert _codes(result) == ["invalid_message_length"]
    assert parser.exporter_count == 0


def test_set_framing_errors_reject_the_whole_message_atomically():
    parser = IpfixParser()
    # A valid Template Set followed by a Set whose length extends beyond the message.
    good_template = b.template_set(256, FLOW_FIELDS)
    oversized_set = struct.pack("!HH", 257, 40) + b"\x00" * 4
    data = _raw_message(good_template + oversized_set)

    result = _feed(parser, data)

    assert result.accepted is False
    assert _codes(result) == ["malformed_message"]
    assert parser.exporter_count == 0  # nothing from the rejected message was applied

    # A Set with an impossible length (< header size).
    short_set = struct.pack("!HH", 257, 2)
    result = _feed(parser, _raw_message(short_set, sequence_number=0, export_time=b.DEFAULT_EXPORT_TIME + 1))
    assert result.accepted is False
    assert _codes(result) == ["malformed_message"]


def test_truncated_header_and_trailing_partial_set_header_are_rejected():
    parser = IpfixParser()

    for too_short in (b"", b"\x00", b"\x00\x0a\x00\x10", b"\x00\x0a\x00\x10" + b"\x00" * 11):
        result = _feed(parser, too_short)
        assert result.accepted is False
        assert _codes(result) == ["truncated_header"]

    # Set header declares its minimum length (4), followed by 2 stray bytes: no valid Set Header.
    body = struct.pack("!HH", 256, 4) + b"\x00\x00"
    result = _feed(parser, _raw_message(body, export_time=b.DEFAULT_EXPORT_TIME + 1))
    assert result.accepted is False
    assert _codes(result) == ["malformed_message"]
    assert "truncated set header" in result.diagnostics[0].detail


def test_truncated_data_record_discards_all_records_of_that_set():
    parser = IpfixParser()
    template = b.template_set(256, FLOW_FIELDS)
    complete = _flow_record(octets=100)
    truncated_tail = complete[:9]  # shorter than the minimum record length (16)

    result = _feed(parser, b.message(template, b.data_set(256, complete, truncated_tail)))

    assert result.accepted is True
    assert _codes(result) == ["malformed_data_set"]
    assert result.records == ()  # not even the complete record of the malformed set is kept


def test_malformed_or_oversized_template_sets_are_rejected_atomically():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    template = b.template_set(256, FLOW_FIELDS)

    # A valid template record followed by a truncated field specifier in the same set.
    bad_body = (
        struct.pack("!HH", 256, 3)
        + b.field_specifier(1, 8)
        + b.field_specifier(8, 4)
        + b.field_specifier(12, 4)
        + struct.pack("!HH", 257, 2)
        + b.field_specifier(1, 8)
    )
    result = _feed(parser, b.message(_raw_set(2, bad_body)))
    assert _codes(result) == ["malformed_template_set"]
    assert parser.template_ids(key) == []  # template 256 from the malformed set was not applied

    for bad_set in (
        b.template_set(10, FLOW_FIELDS),  # reserved template ID
        b.template_set(256, [(1, 0)]),  # zero-length field
        b.template_set(256, FLOW_FIELDS, padding=b"\x01"),  # non-zero padding
    ):
        result = _feed(parser, b.message(bad_set, export_time=b.DEFAULT_EXPORT_TIME + 1))
        assert _codes(result) == ["malformed_template_set"]
        assert parser.template_ids(key) == []

    # Zero padding shorter than a Template Record (4 octets) is fine.
    accepted = _feed(
        parser,
        b.message(b.template_set(256, FLOW_FIELDS, padding=b"\x00\x00"), export_time=b.DEFAULT_EXPORT_TIME + 2),
    )
    assert accepted.diagnostics == ()
    assert parser.template_ids(key) == [256]


def test_malformed_template_set_does_not_prevent_later_sets_from_being_processed():
    parser = IpfixParser()
    bad_template = b.template_set(256, [(1, 0)])
    data = b.message(bad_template, b.data_set(256, _flow_record(octets=100)))

    result = _feed(parser, data)

    assert result.accepted is True
    assert _codes(result) == ["malformed_template_set", "missing_template"]
    assert result.records == ()


def test_reserved_set_id_is_ignored_forward_compatibly():
    parser = IpfixParser()
    data = b.message(
        _raw_set(7, b"\x01\x02\x03\x04"),
        b.template_set(256, FLOW_FIELDS),
        b.data_set(256, _flow_record(octets=100)),
    )

    result = _feed(parser, data)

    assert result.accepted is True
    assert _codes(result) == ["reserved_set_id"]
    assert [r.octets for r in result.records] == [100]


@pytest.mark.parametrize(
    "garbage",
    [
        b"\xff" * 100,
        bytes(range(64)),
        b"\x00\x0a\x00\x20" + b"\x00" * 12,  # declares 32 bytes but has 16
        b"\x00\x0a\x00\x10" + b"\x00" * 12 + b"\x00\x00\x00\x01",  # trailing set id without room
    ],
)
def test_garbage_datagrams_are_rejected_without_raising(garbage):
    parser = IpfixParser()

    result = _feed(parser, garbage)

    assert isinstance(result, DatagramResult)
    assert result.accepted is False
    assert result.records == ()
    assert result.diagnostics


# --- template lifecycle ----------------------------------------------------


def test_missing_template_is_reported_and_the_set_skipped():
    parser = IpfixParser()

    result = _feed(parser, b.message(b.data_set(300, _flow_record(octets=100)), sequence_number=5))

    assert result.accepted is True
    assert result.records == ()
    assert _codes(result) == ["missing_template"]
    assert result.diagnostics[0].template_id == 300
    assert result.diagnostics[0].exporter == ExporterKey(ADDR, PORT, 0)
    assert parser.diagnostics[-1].code == "missing_template"

    # The record count of that message is unknown; the next message becomes the new baseline
    # with the same sequence number and must not be misread as a reset or a gap.
    resumed = _feed(
        parser,
        b.message(
            b.template_set(256, FLOW_FIELDS),
            b.data_set(256, _flow_record(octets=111)),
            sequence_number=5,
            export_time=b.DEFAULT_EXPORT_TIME + 1,
        ),
    )
    assert resumed.diagnostics == ()
    assert [r.octets for r in resumed.records] == [111]

    normal = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(octets=222)), sequence_number=6, export_time=b.DEFAULT_EXPORT_TIME + 2),
    )
    assert normal.diagnostics == ()
    assert [r.octets for r in normal.records] == [222]


def test_expired_template_is_not_used_and_must_be_re_learned():
    parser = IpfixParser(template_lifetime_seconds=60)
    key = ExporterKey(ADDR, PORT, 0)
    _feed(parser, b.message(b.template_set(256, FLOW_FIELDS)), now=NOW)

    within = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(octets=100))),
        now=NOW + timedelta(seconds=59),
    )
    assert within.diagnostics == ()
    assert [r.octets for r in within.records] == [100]

    expired = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(octets=200)), sequence_number=1),
        now=NOW + timedelta(seconds=60),
    )
    assert expired.accepted is True
    assert expired.records == ()
    assert _codes(expired) == ["expired_template"]
    assert parser.template_ids(key) == []  # expired template was discarded

    # The expired message could not be counted, so the same sequence number is the new baseline.
    missing = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(octets=300)), sequence_number=1),
        now=NOW + timedelta(seconds=61),
    )
    assert _codes(missing) == ["missing_template"]


def test_identical_template_refresh_extends_the_lifetime():
    parser = IpfixParser(template_lifetime_seconds=60)
    key = ExporterKey(ADDR, PORT, 0)
    template = b.template_set(256, FLOW_FIELDS)

    _feed(parser, b.message(template), now=NOW)
    refreshed = _feed(parser, b.message(template, export_time=b.DEFAULT_EXPORT_TIME + 50), now=NOW + timedelta(seconds=50))
    assert refreshed.diagnostics == ()  # identical retransmission is a refresh, not an anomaly
    assert parser.template_ids(key) == [256]

    decoded = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(octets=100)), export_time=b.DEFAULT_EXPORT_TIME + 100),
        now=NOW + timedelta(seconds=100),  # would be expired without the refresh
    )
    assert decoded.diagnostics == ()
    assert [r.octets for r in decoded.records] == [100]

    expired = _feed(
        parser,
        b.message(
            b.data_set(256, _flow_record(octets=200)),
            sequence_number=1,  # the previous message carried one Data Record
            export_time=b.DEFAULT_EXPORT_TIME + 111,
        ),
        now=NOW + timedelta(seconds=111),
    )
    assert _codes(expired) == ["expired_template"]


def test_template_redefinition_without_withdrawal_replaces_and_is_reported():
    parser = IpfixParser()
    old_template = b.template_set(256, FLOW_FIELDS)  # octets(8), src, dst
    new_template = b.template_set(256, [(12, 4), (8, 4), (1, 4)])  # dst, src, octets(4)
    _feed(parser, b.message(old_template))

    record = b.record(b.ipv4("203.0.113.20"), b.ipv4("192.168.1.10"), b.uint(900, 4))
    result = _feed(
        parser,
        b.message(new_template, b.data_set(256, record), export_time=b.DEFAULT_EXPORT_TIME + 1),
    )

    assert _codes(result) == ["template_redefined"]
    assert result.diagnostics[0].template_id == 256
    decoded = result.records[0]  # decoded with the new definition
    assert (decoded.source_ipv4, decoded.destination_ipv4, decoded.octets) == (
        "192.168.1.10",
        "203.0.113.20",
        900,
    )


def test_template_withdrawal_and_all_templates_withdrawal():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    _feed(parser, b.message(b.template_set(256, FLOW_FIELDS), b.template_set(257, FLOW_FIELDS)))
    assert parser.template_ids(key) == [256, 257]

    withdrawn = _feed(parser, b.message(b.withdrawal_set([256]), export_time=b.DEFAULT_EXPORT_TIME + 1))
    assert [(d.code, d.template_id) for d in withdrawn.diagnostics] == [("template_withdrawn", 256)]
    assert parser.template_ids(key) == [257]

    data_after = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(octets=100)), export_time=b.DEFAULT_EXPORT_TIME + 2),
    )
    assert data_after.records == ()
    assert _codes(data_after) == ["missing_template"]  # never decoded with a withdrawn template

    unknown = _feed(parser, b.message(b.withdrawal_set([999]), export_time=b.DEFAULT_EXPORT_TIME + 3))
    assert [(d.code, d.template_id) for d in unknown.diagnostics] == [("unknown_template_withdrawal", 999)]

    all_withdrawn = _feed(parser, b.message(b.withdrawal_set([2]), export_time=b.DEFAULT_EXPORT_TIME + 4))
    assert [(d.code, d.template_id) for d in all_withdrawn.diagnostics] == [("template_withdrawn", 257)]
    assert parser.template_ids(key) == []

    again = _feed(parser, b.message(b.withdrawal_set([2]), export_time=b.DEFAULT_EXPORT_TIME + 5))
    assert _codes(again) == ["unknown_template_withdrawal"]


def test_options_template_sets_are_stored_and_options_data_sets_produce_no_flows():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    options = b.options_template_set(300, [(10, 4), (1, 8)], scope_field_count=1)
    data = b.data_set(300, b.record(b.uint(2, 4), b.uint(5000, 8)))

    learned = _feed(parser, b.message(options, data, sequence_number=0))
    assert learned.diagnostics == ()
    assert learned.records == ()  # options data records are not flow records
    assert parser.template_ids(key) == [300]

    # Options data records still count towards the sequence number: the next message has seq 1.
    again = _feed(
        parser,
        b.message(data, sequence_number=1, export_time=b.DEFAULT_EXPORT_TIME + 1),
    )
    assert again.diagnostics == ()
    assert again.records == ()


def test_malformed_options_template_is_rejected():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)

    zero_scope = b.options_template_set(300, [(10, 4), (1, 8)], scope_field_count=0)
    too_many_scopes = b.options_template_set(301, [(10, 4), (1, 8)], scope_field_count=3)

    for bad in (zero_scope, too_many_scopes):
        result = _feed(parser, b.message(bad))
        assert _codes(result) == ["malformed_template_set"]
        assert parser.template_ids(key) == []


def test_all_options_templates_withdrawal_only_affects_options_templates():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    options = b.options_template_set(300, [(10, 4), (1, 8)], scope_field_count=1)
    _feed(parser, b.message(b.template_set(256, FLOW_FIELDS), options))
    assert parser.template_ids(key) == [256, 300]

    # A regular template ID cannot be withdrawn through the options template set.
    wrong_set = _feed(
        parser,
        b.message(b.withdrawal_set([256], set_id=3), export_time=b.DEFAULT_EXPORT_TIME + 1),
    )
    assert _codes(wrong_set) == ["unknown_template_withdrawal"]
    assert parser.template_ids(key) == [256, 300]

    all_options = _feed(
        parser,
        b.message(b.withdrawal_set([3], set_id=3), export_time=b.DEFAULT_EXPORT_TIME + 2),
    )
    assert [(d.code, d.template_id) for d in all_options.diagnostics] == [("template_withdrawn", 300)]
    assert parser.template_ids(key) == [256]


# --- exporter isolation and sequence diagnostics ---------------------------


def test_same_template_id_from_two_exporters_is_isolated():
    parser = IpfixParser()
    exporter_a = {"address": "192.0.2.10", "port": 4739}
    exporter_b = {"address": "192.0.2.20", "port": 4739}
    _feed(parser, b.message(b.template_set(256, FLOW_FIELDS)), **exporter_a)
    _feed(parser, b.message(b.template_set(256, [(12, 4), (8, 4), (1, 4)])), **exporter_b)

    from_a = _feed(parser, b.message(b.data_set(256, _flow_record(octets=111))), **exporter_a)
    from_b = _feed(
        parser,
        b.message(b.data_set(256, b.record(b.ipv4("203.0.113.30"), b.ipv4("192.168.1.11"), b.uint(222, 4)))),
        **exporter_b,
    )

    assert parser.exporter_count == 2
    assert [(r.octets, r.source_ipv4, r.destination_ipv4) for r in from_a.records] == [
        (111, "192.168.1.10", "203.0.113.20")
    ]
    assert [(r.octets, r.source_ipv4, r.destination_ipv4) for r in from_b.records] == [
        (222, "192.168.1.11", "203.0.113.30")
    ]
    assert from_a.diagnostics == () and from_b.diagnostics == ()


def test_templates_are_not_shared_with_other_exporters_or_source_ports():
    parser = IpfixParser()
    _feed(parser, b.message(b.template_set(256, FLOW_FIELDS)), address="192.0.2.10", port=4739)

    other_address = _feed(
        parser, b.message(b.data_set(256, _flow_record())), address="192.0.2.20", port=4739
    )
    other_port = _feed(
        parser, b.message(b.data_set(256, _flow_record())), address="192.0.2.10", port=5000
    )

    assert _codes(other_address) == ["missing_template"]
    assert _codes(other_port) == ["missing_template"]
    assert other_address.records == () and other_port.records == ()


def test_same_template_id_across_observation_domains_is_isolated():
    parser = IpfixParser()
    base = {"address": ADDR, "port": PORT}
    _feed(
        parser,
        b.message(b.template_set(256, FLOW_FIELDS), observation_domain_id=1),
        **base,
    )
    _feed(
        parser,
        b.message(b.template_set(256, [(12, 4), (8, 4), (1, 4)]), observation_domain_id=2),
        **base,
    )

    domain_one = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(octets=111)), observation_domain_id=1),
        **base,
    )
    domain_two = _feed(
        parser,
        b.message(
            b.data_set(256, b.record(b.ipv4("203.0.113.30"), b.ipv4("192.168.1.11"), b.uint(222, 4))),
            observation_domain_id=2,
        ),
        **base,
    )

    assert [(r.octets, r.source_ipv4) for r in domain_one.records] == [(111, "192.168.1.10")]
    assert [(r.octets, r.source_ipv4) for r in domain_two.records] == [(222, "192.168.1.11")]
    assert domain_one.records[0].exporter == ExporterKey(ADDR, PORT, 1)
    assert domain_two.records[0].exporter == ExporterKey(ADDR, PORT, 2)
    assert parser.template_ids(ExporterKey(ADDR, PORT, 1)) == [256]
    assert parser.template_ids(ExporterKey(ADDR, PORT, 2)) == [256]


def test_backward_sequence_is_ambiguous_and_retains_templates_and_data_decoding():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    _feed(
        parser,
        b.message(
            b.template_set(256, FLOW_FIELDS),
            b.data_set(256, _flow_record(100), _flow_record(200)),
            sequence_number=10,
        ),
    )
    normal = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(300)), sequence_number=12, export_time=b.DEFAULT_EXPORT_TIME + 1),
    )
    assert normal.diagnostics == ()  # expected 10 + 2 = 12
    assert [r.octets for r in normal.records] == [300]

    # A backwards sequence may be reordering, duplication or a restart; a restart is not
    # confirmed from the sequence alone, so valid templates are retained and data decodes.
    backward = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(400)), sequence_number=0, export_time=b.DEFAULT_EXPORT_TIME + 2),
    )
    assert _codes(backward) == ["sequence_backward"]
    assert "not confirmed" in backward.diagnostics[0].detail
    assert "retained" in backward.diagnostics[0].detail
    assert [r.octets for r in backward.records] == [400]
    assert parser.template_ids(key) == [256]

    # The new sequence value becomes the baseline; the next message decodes silently.
    fresh = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(500)), sequence_number=1, export_time=b.DEFAULT_EXPORT_TIME + 3),
    )
    assert fresh.diagnostics == ()
    assert [r.octets for r in fresh.records] == [500]
    assert parser.template_ids(key) == [256]


def test_genuine_exporter_restart_with_redefined_template_replaces_definition():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    _feed(
        parser,
        b.message(
            b.template_set(256, FLOW_FIELDS),
            b.data_set(256, _flow_record(100), _flow_record(200)),
            sequence_number=10,
        ),
    )
    _feed(
        parser,
        b.message(b.data_set(256, _flow_record(300)), sequence_number=12, export_time=b.DEFAULT_EXPORT_TIME + 1),
    )

    # A genuine restart that redefines template 256 is a confirmed template change; the new
    # definition replaces the old one and no stale definition is silently used.
    new_fields = [(12, 4), (8, 4), (1, 4)]  # destinationIPv4, sourceIPv4, octetDeltaCount(4)
    new_record = b.record(b.ipv4("203.0.113.20"), b.ipv4("192.168.1.10"), b.uint(900, 4))
    restart = _feed(
        parser,
        b.message(
            b.template_set(256, new_fields),
            b.data_set(256, new_record),
            sequence_number=1,
            export_time=b.DEFAULT_EXPORT_TIME + 2,
        ),
    )
    assert _codes(restart) == ["template_redefined", "sequence_backward"]
    assert len(restart.records) == 1
    record = restart.records[0]
    assert (record.source_ipv4, record.destination_ipv4) == ("192.168.1.10", "203.0.113.20")
    assert (record.octets, record.octets_counter) == (900, "octetDeltaCount")
    assert [(f.ie_id, f.length) for f in parser.templates(key)[0].fields] == new_fields

    # Following message of the new incarnation uses the new definition and decodes silently.
    follow = _feed(
        parser,
        b.message(
            b.data_set(256, b.record(b.ipv4("203.0.113.30"), b.ipv4("192.168.1.11"), b.uint(700, 4))),
            sequence_number=2,
            export_time=b.DEFAULT_EXPORT_TIME + 3,
        ),
    )
    assert follow.diagnostics == ()
    assert [(r.source_ipv4, r.destination_ipv4, r.octets) for r in follow.records] == [
        ("192.168.1.11", "203.0.113.30", 700)
    ]


def test_sequence_gap_is_reported_as_diagnostic_and_arrived_records_are_kept():
    parser = IpfixParser()
    _feed(
        parser,
        b.message(
            b.template_set(256, FLOW_FIELDS),
            b.data_set(256, _flow_record(100), _flow_record(200)),
            sequence_number=100,
        ),
    )

    result = _feed(
        parser,
        b.message(
            b.data_set(256, _flow_record(300), _flow_record(400)),
            sequence_number=105,  # expected 102
            export_time=b.DEFAULT_EXPORT_TIME + 1,
        ),
    )

    assert _codes(result) == ["sequence_gap"]
    gap = result.diagnostics[0]
    assert gap.missing_records == 3
    assert gap.sequence_number == 105
    assert "not a byte-loss measurement" in gap.detail
    assert [r.octets for r in result.records] == [300, 400]


def test_sequence_gap_retains_templates_and_subsequent_data_only_message_decodes():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    _feed(
        parser,
        b.message(
            b.template_set(256, FLOW_FIELDS),
            b.data_set(256, _flow_record(100), _flow_record(200)),
            sequence_number=100,
        ),
    )
    gap = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(300)), sequence_number=105, export_time=b.DEFAULT_EXPORT_TIME + 1),
    )
    assert _codes(gap) == ["sequence_gap"]
    assert gap.diagnostics[0].missing_records == 3
    assert [r.octets for r in gap.records] == [300]
    assert parser.template_ids(key) == [256]

    follow = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(400)), sequence_number=106, export_time=b.DEFAULT_EXPORT_TIME + 2),
    )
    assert follow.diagnostics == ()
    assert [r.octets for r in follow.records] == [400]
    assert parser.template_ids(key) == [256]


# --- Softflowd sequence convention and anomaly retention -------------------

SOFTFLOWD_FLOW_TEMPLATE_ID = 1024
SOFTFLOWD_OPTIONS_TEMPLATE_ID = 256
SOFTFLOWD_OPTIONS_FIELDS = [(143, 4), (305, 4), (306, 4), (304, 2)]


def _softflowd_options_record() -> bytes:
    # scope meteringProcessId=1120; samplingPacketInterval=1, samplingPacketSpace=0,
    # selectorAlgorithm=1 -> explicit unsampled evidence, as emitted by Softflowd without -s.
    return b.record(b.uint(1120, 4), b.uint(1, 4), b.uint(0, 4), b.uint(1, 2))


def _softflowd_initial_message(
    *, flow_count: int = 5, sequence_number: int = 5, observation_domain_id: int = 0
) -> bytes:
    flow_records = [_flow_record(octets=100 * (index + 1)) for index in range(flow_count)]
    return b.message(
        b.template_set(SOFTFLOWD_FLOW_TEMPLATE_ID, FLOW_FIELDS),
        b.options_template_set(
            SOFTFLOWD_OPTIONS_TEMPLATE_ID, SOFTFLOWD_OPTIONS_FIELDS, scope_field_count=1
        ),
        b.data_set(SOFTFLOWD_OPTIONS_TEMPLATE_ID, _softflowd_options_record()),
        b.data_set(SOFTFLOWD_FLOW_TEMPLATE_ID, *flow_records),
        sequence_number=sequence_number,
        observation_domain_id=observation_domain_id,
    )


def test_softflowd_pattern_data_only_message_decodes_without_reset_or_missing_template():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    # Initial message: sequence 5, five Flow Records, one Options Data Record, templates
    # 1024 and 256 present (exact Softflowd 1.1.0 Step 5 pattern).
    initial = _feed(parser, _softflowd_initial_message(flow_count=5, sequence_number=5))
    assert initial.diagnostics == ()
    assert [r.octets for r in initial.records] == [100, 200, 300, 400, 500]
    assert all(r.sampling is SamplingEvidence.UNSAMPLED for r in initial.records)
    assert parser.template_ids(key) == [SOFTFLOWD_OPTIONS_TEMPLATE_ID, SOFTFLOWD_FLOW_TEMPLATE_ID]

    # Next message: sequence 6, one Flow Record, Data Set 1024 only, no Template Set.
    following = _feed(
        parser,
        b.message(
            b.data_set(SOFTFLOWD_FLOW_TEMPLATE_ID, _flow_record(octets=600)),
            sequence_number=6,
            export_time=b.DEFAULT_EXPORT_TIME + 1,
        ),
    )
    assert following.diagnostics == ()
    assert "sequence_reset" not in _codes(following)
    assert "missing_template" not in _codes(following)
    assert [r.octets for r in following.records] == [600]
    assert following.records[0].sampling is SamplingEvidence.UNSAMPLED
    assert parser.template_ids(key) == [SOFTFLOWD_OPTIONS_TEMPLATE_ID, SOFTFLOWD_FLOW_TEMPLATE_ID]


def test_multiple_consecutive_softflowd_data_only_messages_decode_without_diagnostics():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    assert _feed(parser, _softflowd_initial_message()).diagnostics == ()

    # Softflowd sequence = inclusive cumulative Flow Records (Options Data Records excluded).
    for sequence_number, octets in ((6, [600]), (7, [700]), (9, [800, 900]), (10, [1000])):
        result = _feed(
            parser,
            b.message(
                b.data_set(
                    SOFTFLOWD_FLOW_TEMPLATE_ID,
                    *[_flow_record(octets=value) for value in octets],
                ),
                sequence_number=sequence_number,
                export_time=b.DEFAULT_EXPORT_TIME + sequence_number,
            ),
        )
        assert result.diagnostics == ()
        assert [r.octets for r in result.records] == octets
        assert parser.template_ids(key) == [SOFTFLOWD_OPTIONS_TEMPLATE_ID, SOFTFLOWD_FLOW_TEMPLATE_ID]


def test_softflowd_template_refresh_counts_flow_records_but_not_options_records():
    parser = IpfixParser(template_lifetime_seconds=60)
    key = ExporterKey(ADDR, PORT, 0)
    _feed(parser, _softflowd_initial_message(), now=NOW)
    _feed(
        parser,
        b.message(
            b.data_set(SOFTFLOWD_FLOW_TEMPLATE_ID, _flow_record(600)),
            sequence_number=6,
            export_time=b.DEFAULT_EXPORT_TIME + 1,
        ),
        now=NOW + timedelta(seconds=1),
    )

    # Refresh packet at sequence 7 = 6 + 1 Flow Record; its Options Data Record is not counted.
    refresh = _feed(
        parser,
        b.message(
            b.template_set(SOFTFLOWD_FLOW_TEMPLATE_ID, FLOW_FIELDS),
            b.options_template_set(
                SOFTFLOWD_OPTIONS_TEMPLATE_ID, SOFTFLOWD_OPTIONS_FIELDS, scope_field_count=1
            ),
            b.data_set(SOFTFLOWD_OPTIONS_TEMPLATE_ID, _softflowd_options_record()),
            b.data_set(SOFTFLOWD_FLOW_TEMPLATE_ID, _flow_record(700)),
            sequence_number=7,
            export_time=b.DEFAULT_EXPORT_TIME + 2,
        ),
        now=NOW + timedelta(seconds=50),
    )
    assert refresh.diagnostics == ()
    assert [r.octets for r in refresh.records] == [700]
    assert len(refresh.options) == 1
    assert parser.template_ids(key) == [SOFTFLOWD_OPTIONS_TEMPLATE_ID, SOFTFLOWD_FLOW_TEMPLATE_ID]

    # NOW+100 is past the original 60s lifetime but within 60s of the refresh at NOW+50.
    after = _feed(
        parser,
        b.message(
            b.data_set(SOFTFLOWD_FLOW_TEMPLATE_ID, _flow_record(800)),
            sequence_number=8,
            export_time=b.DEFAULT_EXPORT_TIME + 3,
        ),
        now=NOW + timedelta(seconds=100),
    )
    assert after.diagnostics == ()
    assert [r.octets for r in after.records] == [800]


def test_softflowd_convention_forward_gap_keeps_templates_and_decodes():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    _feed(parser, _softflowd_initial_message())
    _feed(
        parser,
        b.message(
            b.data_set(SOFTFLOWD_FLOW_TEMPLATE_ID, _flow_record(600)),
            sequence_number=6,
            export_time=b.DEFAULT_EXPORT_TIME + 1,
        ),
    )

    gap = _feed(
        parser,
        b.message(
            b.data_set(SOFTFLOWD_FLOW_TEMPLATE_ID, _flow_record(700)),
            sequence_number=9,  # inclusive flow-record expectation is 6 + 1 = 7
            export_time=b.DEFAULT_EXPORT_TIME + 2,
        ),
    )
    assert _codes(gap) == ["sequence_gap"]
    assert gap.diagnostics[0].missing_records == 2
    assert [r.octets for r in gap.records] == [700]
    assert parser.template_ids(key) == [SOFTFLOWD_OPTIONS_TEMPLATE_ID, SOFTFLOWD_FLOW_TEMPLATE_ID]


def test_softflowd_stream_restart_is_reported_as_ambiguous_and_decodes():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    _feed(parser, _softflowd_initial_message())
    _feed(
        parser,
        b.message(
            b.data_set(SOFTFLOWD_FLOW_TEMPLATE_ID, _flow_record(600)),
            sequence_number=6,
            export_time=b.DEFAULT_EXPORT_TIME + 1,
        ),
    )

    # Restarted exporter starts over: sequence 2 for two Flow Records plus options data.
    restart = _feed(
        parser,
        b.message(
            b.template_set(SOFTFLOWD_FLOW_TEMPLATE_ID, FLOW_FIELDS),
            b.options_template_set(
                SOFTFLOWD_OPTIONS_TEMPLATE_ID, SOFTFLOWD_OPTIONS_FIELDS, scope_field_count=1
            ),
            b.data_set(SOFTFLOWD_OPTIONS_TEMPLATE_ID, _softflowd_options_record()),
            b.data_set(SOFTFLOWD_FLOW_TEMPLATE_ID, _flow_record(700), _flow_record(800)),
            sequence_number=2,
            export_time=b.DEFAULT_EXPORT_TIME + 2,
        ),
    )
    assert _codes(restart) == ["sequence_backward"]
    assert "not confirmed" in restart.diagnostics[0].detail
    assert [r.octets for r in restart.records] == [700, 800]
    assert parser.template_ids(key) == [SOFTFLOWD_OPTIONS_TEMPLATE_ID, SOFTFLOWD_FLOW_TEMPLATE_ID]

    # The restarted sequence continues under the inclusive flow-record convention.
    following = _feed(
        parser,
        b.message(
            b.data_set(SOFTFLOWD_FLOW_TEMPLATE_ID, _flow_record(900)),
            sequence_number=3,
            export_time=b.DEFAULT_EXPORT_TIME + 3,
        ),
    )
    assert following.diagnostics == ()
    assert [r.octets for r in following.records] == [900]


def test_softflowd_restart_rearms_candidate_convention_for_next_data_only_message():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    # A single initial Softflowd-style message: convention is only a candidate until the next
    # message confirms it.
    first = _feed(parser, _softflowd_initial_message())
    assert first.diagnostics == ()

    # Restarted Softflowd stream: fresh sequence equal to its Flow Record count, with options.
    restart = _feed(
        parser,
        b.message(
            b.template_set(SOFTFLOWD_FLOW_TEMPLATE_ID, FLOW_FIELDS),
            b.options_template_set(
                SOFTFLOWD_OPTIONS_TEMPLATE_ID, SOFTFLOWD_OPTIONS_FIELDS, scope_field_count=1
            ),
            b.data_set(SOFTFLOWD_OPTIONS_TEMPLATE_ID, _softflowd_options_record()),
            b.data_set(
                SOFTFLOWD_FLOW_TEMPLATE_ID,
                _flow_record(700),
                _flow_record(800),
                _flow_record(900),
            ),
            sequence_number=3,
            export_time=b.DEFAULT_EXPORT_TIME + 1,
        ),
    )
    assert _codes(restart) == ["sequence_backward"]
    assert [r.octets for r in restart.records] == [700, 800, 900]
    assert parser.template_ids(key) == [SOFTFLOWD_OPTIONS_TEMPLATE_ID, SOFTFLOWD_FLOW_TEMPLATE_ID]

    # Next data-only message confirms the inclusive flow-record convention silently (3 + 1 = 4).
    following = _feed(
        parser,
        b.message(
            b.data_set(SOFTFLOWD_FLOW_TEMPLATE_ID, _flow_record(1000)),
            sequence_number=4,
            export_time=b.DEFAULT_EXPORT_TIME + 2,
        ),
    )
    assert following.diagnostics == ()
    assert [r.octets for r in following.records] == [1000]
    assert parser.template_ids(key) == [SOFTFLOWD_OPTIONS_TEMPLATE_ID, SOFTFLOWD_FLOW_TEMPLATE_ID]


def test_rfc7011_sequence_counts_flow_and_options_data_records():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    # First message at sequence 0: one Options Data Record + one Flow Record = 2 Data Records.
    first = _feed(
        parser,
        b.message(
            b.template_set(256, FLOW_FIELDS),
            b.options_template_set(300, SOFTFLOWD_OPTIONS_FIELDS, scope_field_count=1),
            b.data_set(300, _softflowd_options_record()),
            b.data_set(256, _flow_record(100)),
            sequence_number=0,
        ),
    )
    assert first.diagnostics == ()
    assert [r.octets for r in first.records] == [100]

    # RFC expectation is 0 + 2 = 2 (the Options Data Record is included).
    second = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(200)), sequence_number=2, export_time=b.DEFAULT_EXPORT_TIME + 1),
    )
    assert second.diagnostics == ()
    assert [r.octets for r in second.records] == [200]

    # Options-only message: one Data Record, expected 2 + 1 = 3.
    third = _feed(
        parser,
        b.message(
            b.data_set(300, _softflowd_options_record()),
            sequence_number=3,
            export_time=b.DEFAULT_EXPORT_TIME + 2,
        ),
    )
    assert third.diagnostics == ()

    # Flow message expected 3 + 1 = 4.
    fourth = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(300)), sequence_number=4, export_time=b.DEFAULT_EXPORT_TIME + 3),
    )
    assert fourth.diagnostics == ()
    assert [r.octets for r in fourth.records] == [300]
    assert parser.template_ids(key) == [256, 300]


def test_rfc_stream_with_options_record_does_not_adopt_softflowd_convention():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    # RFC first message starts at sequence 0 while carrying one flow + one options record, so
    # it does not qualify for the narrow Softflowd inclusive-flow pattern (seq != flow count).
    first = _feed(
        parser,
        b.message(
            b.template_set(256, FLOW_FIELDS),
            b.options_template_set(300, SOFTFLOWD_OPTIONS_FIELDS, scope_field_count=1),
            b.data_set(300, _softflowd_options_record()),
            b.data_set(256, _flow_record(100)),
            sequence_number=0,
        ),
    )
    assert first.diagnostics == ()

    # Expected is 0 + 2 = 2. Sequence 1 is forward progress but short of expected: it is
    # reported as a mismatch, not silently accepted as Softflowd numbering.
    second = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(200)), sequence_number=1, export_time=b.DEFAULT_EXPORT_TIME + 1),
    )
    assert _codes(second) == ["sequence_mismatch"]
    assert [r.octets for r in second.records] == [200]
    assert parser.template_ids(key) == [256, 300]


def test_backward_reordered_and_repeated_sequences_keep_templates_and_decode():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    _feed(
        parser,
        b.message(
            b.template_set(256, FLOW_FIELDS),
            b.data_set(256, _flow_record(100), _flow_record(200)),
            sequence_number=10,
        ),
    )

    backward = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(300)), sequence_number=8, export_time=b.DEFAULT_EXPORT_TIME + 1),
    )
    assert _codes(backward) == ["sequence_backward"]
    assert "not confirmed" in backward.diagnostics[0].detail
    assert [r.octets for r in backward.records] == [300]
    assert parser.template_ids(key) == [256]

    resumed = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(400)), sequence_number=9, export_time=b.DEFAULT_EXPORT_TIME + 2),
    )
    assert resumed.diagnostics == ()
    assert [r.octets for r in resumed.records] == [400]

    # A non-identical datagram repeating the previous sequence (duplicate/reorder).
    repeated = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(500)), sequence_number=9, export_time=b.DEFAULT_EXPORT_TIME + 3),
    )
    assert _codes(repeated) == ["sequence_repeated"]
    assert "not confirmed" in repeated.diagnostics[0].detail
    assert [r.octets for r in repeated.records] == [500]
    assert parser.template_ids(key) == [256]


def test_sequence_wraparound_is_handled_modulo_2_32():
    parser = IpfixParser()
    key = ExporterKey(ADDR, PORT, 0)
    _feed(
        parser,
        b.message(
            b.template_set(256, FLOW_FIELDS),
            b.data_set(256, _flow_record(100), _flow_record(200)),
            sequence_number=0xFFFFFFFE,
        ),
    )
    wrapped = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(300)), sequence_number=0, export_time=b.DEFAULT_EXPORT_TIME + 1),
    )
    assert wrapped.diagnostics == ()  # 0xFFFFFFFE + 2 == 0 modulo 2^32
    assert [r.octets for r in wrapped.records] == [300]
    follow = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(400)), sequence_number=1, export_time=b.DEFAULT_EXPORT_TIME + 2),
    )
    assert follow.diagnostics == ()
    assert [r.octets for r in follow.records] == [400]
    assert parser.template_ids(key) == [256]

    # Forward gap across the wraparound boundary (expected 0, observed 3).
    gap_parser = IpfixParser()
    _feed(
        gap_parser,
        b.message(
            b.template_set(256, FLOW_FIELDS),
            b.data_set(256, _flow_record(100), _flow_record(200)),
            sequence_number=0xFFFFFFFE,
        ),
    )
    gap = _feed(
        gap_parser,
        b.message(b.data_set(256, _flow_record(300)), sequence_number=3, export_time=b.DEFAULT_EXPORT_TIME + 1),
    )
    assert _codes(gap) == ["sequence_gap"]
    assert gap.diagnostics[0].missing_records == 3
    assert [r.octets for r in gap.records] == [300]
    assert gap_parser.template_ids(ExporterKey(ADDR, PORT, 0)) == [256]

    # Backward jump across the wraparound boundary keeps templates and decodes.
    back_parser = IpfixParser()
    _feed(
        back_parser,
        b.message(
            b.template_set(256, FLOW_FIELDS),
            b.data_set(256, _flow_record(100), _flow_record(200)),
            sequence_number=0xFFFFFFFE,
        ),
    )
    back = _feed(
        back_parser,
        b.message(
            b.data_set(256, _flow_record(300)),
            sequence_number=0xFFFFFFFD,
            export_time=b.DEFAULT_EXPORT_TIME + 1,
        ),
    )
    assert _codes(back) == ["sequence_backward"]
    assert [r.octets for r in back.records] == [300]
    assert back_parser.template_ids(ExporterKey(ADDR, PORT, 0)) == [256]


def test_template_refresh_after_sequence_anomaly_extends_lifetime():
    parser = IpfixParser(template_lifetime_seconds=60)
    key = ExporterKey(ADDR, PORT, 0)
    _feed(
        parser,
        b.message(b.template_set(256, FLOW_FIELDS), b.data_set(256, _flow_record(100)), sequence_number=10),
        now=NOW,
    )
    backward = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(200)), sequence_number=5, export_time=b.DEFAULT_EXPORT_TIME + 1),
        now=NOW + timedelta(seconds=1),
    )
    assert _codes(backward) == ["sequence_backward"]
    assert [r.octets for r in backward.records] == [200]

    refreshed = _feed(
        parser,
        b.message(
            b.template_set(256, FLOW_FIELDS),
            b.data_set(256, _flow_record(300)),
            sequence_number=6,
            export_time=b.DEFAULT_EXPORT_TIME + 2,
        ),
        now=NOW + timedelta(seconds=50),
    )
    assert refreshed.diagnostics == ()
    assert [r.octets for r in refreshed.records] == [300]

    # NOW+100 is past the original 60s lifetime but within 60s of the refresh.
    after = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(400)), sequence_number=7, export_time=b.DEFAULT_EXPORT_TIME + 3),
        now=NOW + timedelta(seconds=100),
    )
    assert after.diagnostics == ()
    assert [r.octets for r in after.records] == [400]
    assert parser.template_ids(key) == [256]


def test_template_expiry_still_applies_after_sequence_anomaly():
    parser = IpfixParser(template_lifetime_seconds=60)
    key = ExporterKey(ADDR, PORT, 0)
    _feed(
        parser,
        b.message(b.template_set(256, FLOW_FIELDS), b.data_set(256, _flow_record(100)), sequence_number=10),
        now=NOW,
    )
    backward = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(200)), sequence_number=5, export_time=b.DEFAULT_EXPORT_TIME + 1),
        now=NOW + timedelta(seconds=1),
    )
    assert _codes(backward) == ["sequence_backward"]

    expired = _feed(
        parser,
        b.message(b.data_set(256, _flow_record(300)), sequence_number=6, export_time=b.DEFAULT_EXPORT_TIME + 2),
        now=NOW + timedelta(seconds=61),
    )
    assert _codes(expired) == ["expired_template"]
    assert expired.records == ()
    assert parser.template_ids(key) == []


def test_sequence_convention_is_isolated_per_exporter_and_observation_domain():
    parser = IpfixParser()
    # Exporter/domain A adopts the inclusive flow-record convention.
    assert _feed(parser, _softflowd_initial_message()).diagnostics == ()
    confirm_a = _feed(
        parser,
        b.message(
            b.data_set(SOFTFLOWD_FLOW_TEMPLATE_ID, _flow_record(600)),
            sequence_number=6,
            export_time=b.DEFAULT_EXPORT_TIME + 1,
        ),
    )
    assert confirm_a.diagnostics == ()

    # Same address/port, different Observation Domain: RFC default, must not inherit A's convention.
    b_key = ExporterKey(ADDR, PORT, 1)
    _feed(
        parser,
        b.message(
            b.template_set(SOFTFLOWD_FLOW_TEMPLATE_ID, FLOW_FIELDS),
            b.data_set(
                SOFTFLOWD_FLOW_TEMPLATE_ID,
                _flow_record(100),
                _flow_record(200),
            ),
            sequence_number=10,
            observation_domain_id=1,
        ),
    )
    b_result = _feed(
        parser,
        b.message(
            b.data_set(SOFTFLOWD_FLOW_TEMPLATE_ID, _flow_record(300)),
            sequence_number=11,
            observation_domain_id=1,
            export_time=b.DEFAULT_EXPORT_TIME + 2,
        ),
    )
    assert _codes(b_result) == ["sequence_mismatch"]
    assert [r.octets for r in b_result.records] == [300]
    assert parser.template_ids(b_key) == [SOFTFLOWD_FLOW_TEMPLATE_ID]

    # Another exporter (different source port) follows the Softflowd pattern independently.
    c_key = ExporterKey(ADDR, PORT + 1, 0)
    _feed(parser, _softflowd_initial_message(), port=PORT + 1)
    c_confirm = _feed(
        parser,
        b.message(
            b.data_set(SOFTFLOWD_FLOW_TEMPLATE_ID, _flow_record(700)),
            sequence_number=6,
            export_time=b.DEFAULT_EXPORT_TIME + 3,
        ),
        port=PORT + 1,
    )
    assert c_confirm.diagnostics == ()
    assert [r.octets for r in c_confirm.records] == [700]
    assert parser.template_ids(c_key) == [SOFTFLOWD_OPTIONS_TEMPLATE_ID, SOFTFLOWD_FLOW_TEMPLATE_ID]

    # Exporter/domain A continues undisturbed by the other streams' state.
    a_next = _feed(
        parser,
        b.message(
            b.data_set(SOFTFLOWD_FLOW_TEMPLATE_ID, _flow_record(800)),
            sequence_number=7,
            export_time=b.DEFAULT_EXPORT_TIME + 4,
        ),
    )
    assert a_next.diagnostics == ()
    assert [r.octets for r in a_next.records] == [800]


def test_duplicate_datagram_is_ignored_diagnostically():
    parser = IpfixParser()
    datagram = b.message(b.template_set(256, FLOW_FIELDS), b.data_set(256, _flow_record(octets=100)))

    first = _feed(parser, datagram)
    second = _feed(parser, datagram)

    assert first.accepted is True
    assert [r.octets for r in first.records] == [100]
    assert second.accepted is False
    assert second.records == ()
    assert _codes(second) == ["duplicate_datagram"]


# --- bounded state ---------------------------------------------------------


def test_template_limit_evicts_least_recently_refreshed_template():
    parser = IpfixParser(max_templates_per_exporter=2)
    key = ExporterKey(ADDR, PORT, 0)
    _feed(parser, b.message(b.template_set(256, FLOW_FIELDS), b.template_set(257, FLOW_FIELDS)))
    assert parser.template_ids(key) == [256, 257]

    # Refresh 256 so that 257 becomes the least recently refreshed template.
    _feed(parser, b.message(b.template_set(256, FLOW_FIELDS), export_time=b.DEFAULT_EXPORT_TIME + 1))
    result = _feed(parser, b.message(b.template_set(258, FLOW_FIELDS), export_time=b.DEFAULT_EXPORT_TIME + 2))

    assert [(d.code, d.template_id) for d in result.diagnostics] == [("template_evicted", 257)]
    assert parser.template_ids(key) == [256, 258]

    evicted = _feed(
        parser,
        b.message(b.data_set(257, _flow_record()), export_time=b.DEFAULT_EXPORT_TIME + 3),
    )
    assert _codes(evicted) == ["missing_template"]


def test_exporter_limit_evicts_least_recently_used_exporter():
    parser = IpfixParser(max_exporters=2)
    _feed(parser, b.message(b.template_set(256, FLOW_FIELDS)), address="192.0.2.10")
    _feed(parser, b.message(b.template_set(256, FLOW_FIELDS)), address="192.0.2.20")
    # Touch 192.0.2.10 so that 192.0.2.20 becomes the least recently used exporter.
    _feed(
        parser,
        b.message(b.template_set(256, FLOW_FIELDS), export_time=b.DEFAULT_EXPORT_TIME + 1),
        address="192.0.2.10",
    )

    result = _feed(parser, b.message(b.template_set(256, FLOW_FIELDS)), address="192.0.2.30")

    assert _codes(result) == ["exporter_evicted"]
    assert "192.0.2.20" in result.diagnostics[0].detail
    assert parser.exporter_count == 2
    assert parser.template_ids(ExporterKey("192.0.2.20", PORT, 0)) == []  # evicted state is gone
    assert parser.template_ids(ExporterKey("192.0.2.10", PORT, 0)) == [256]

    # Re-registering the evicted exporter inserts it again (and evicts the current LRU exporter);
    # its Data Set is skipped as missing a template, never decoded with another exporter's template.
    evicted_data = _feed(
        parser,
        b.message(b.data_set(256, _flow_record()), export_time=b.DEFAULT_EXPORT_TIME + 5),
        address="192.0.2.20",
    )
    assert _codes(evicted_data) == ["exporter_evicted", "missing_template"]
    assert evicted_data.records == ()


def test_diagnostic_history_is_bounded():
    parser = IpfixParser(max_diagnostics=3)

    for index in range(6):
        _feed(parser, b.message(version=9, export_time=b.DEFAULT_EXPORT_TIME + index))

    assert len(parser.diagnostics) == 3
    assert all(d.code == "invalid_version" for d in parser.diagnostics)


def test_parser_rejects_invalid_limits():
    with pytest.raises(ValueError):
        IpfixParser(template_lifetime_seconds=0)
    with pytest.raises(ValueError):
        IpfixParser(max_exporters=0)
    with pytest.raises(ValueError):
        IpfixParser(max_templates_per_exporter=0)
    with pytest.raises(ValueError):
        IpfixParser(duplicate_window=-1)


# --- sampling detection ----------------------------------------------------

OPTIONS_TEMPLATE_ID = 300
METERING_OPTIONS_FIELDS = [(143, 4), (304, 2), (305, 4), (306, 4)]  # scope: meteringProcessId


def _sampling_flow_template(extra_fields):
    return b.template_set(256, [(1, 8), (8, 4), (12, 4), *extra_fields])


def _sampling_flow(values, *, octets=1000):
    return b.record(
        b.uint(octets, 8),
        b.ipv4("192.168.1.10"),
        b.ipv4("203.0.113.20"),
        *values,
    )


def _metering_options(metring_id=1, alg=1, interval=1, space=1):
    return b.record(b.uint(metring_id, 4), b.uint(alg, 2), b.uint(interval, 4), b.uint(space, 4))


def _options_plus_flow(
    parser,
    *,
    now=NOW,
    odid=0,
    address=ADDR,
    port=PORT,
    sequence_number=0,
    export_time=b.DEFAULT_EXPORT_TIME,
    options_values=None,
    flow_octets=1000,
):
    """Send options template + options data + plain flow template + flow in one message."""
    options_record = options_values or _metering_options()
    message = b.message(
        b.options_template_set(OPTIONS_TEMPLATE_ID, METERING_OPTIONS_FIELDS, scope_field_count=1),
        b.data_set(OPTIONS_TEMPLATE_ID, options_record),
        b.template_set(256, FLOW_FIELDS),
        b.data_set(256, _flow_record(octets=flow_octets)),
        sequence_number=sequence_number,
        observation_domain_id=odid,
        export_time=export_time,
    )
    return _feed(parser, message, address=address, port=port, now=now)


def test_flow_without_sampling_information_is_unknown_not_unsampled():
    parser = IpfixParser()

    result = _feed(
        parser,
        b.message(b.template_set(256, FLOW_FIELDS), b.data_set(256, _flow_record(octets=1000))),
    )

    record = result.records[0]
    assert record.sampling is SamplingEvidence.UNKNOWN
    assert record.sampling_indicators is None
    assert record.selector_id is None


def test_flow_record_sampling_interval_34_one_is_explicitly_unsampled():
    parser = IpfixParser()

    result = _feed(
        parser,
        b.message(
            _sampling_flow_template([(34, 4)]),
            b.data_set(256, _sampling_flow([b.uint(1, 4)])),
        ),
    )

    record = result.records[0]
    assert record.sampling_indicators == SamplingIndicators(sampling_interval=1)
    assert record.sampling is SamplingEvidence.UNSAMPLED


@pytest.mark.parametrize(
    ("fields", "values"),
    [
        ([(34, 4)], [b.uint(10, 4)]),  # 1-in-10 sampling
        ([(35, 1)], [b.uint(1, 1)]),  # algorithm present without a rate: still sampled
        ([(34, 4), (35, 1)], [b.uint(1, 4), b.uint(2, 1)]),  # algorithm beats interval == 1
        ([(34, 4), (35, 1)], [b.uint(10, 4), b.uint(1, 1)]),
    ],
)
def test_flow_record_deprecated_sampling_ies_34_and_35_mark_sampled(fields, values):
    parser = IpfixParser()

    result = _feed(
        parser,
        b.message(
            _sampling_flow_template(fields),
            b.data_set(256, _sampling_flow(values)),
        ),
    )

    assert result.records[0].sampling is SamplingEvidence.SAMPLED


@pytest.mark.parametrize(
    ("selector_algorithm", "interval", "space", "expected"),
    [
        (1, 1, 0, SamplingEvidence.UNSAMPLED),  # systematic count-based, no packets skipped
        (1, 1, 9, SamplingEvidence.SAMPLED),
        (1, 2, 8, SamplingEvidence.SAMPLED),
        (2, None, None, SamplingEvidence.SAMPLED),  # systematic time-based
        (3, None, None, SamplingEvidence.SAMPLED),  # random n-out-of-N
        (4, None, None, SamplingEvidence.SAMPLED),  # uniform probabilistic
        (5, None, None, SamplingEvidence.UNKNOWN),  # filtering is not statistical sampling
        (8, None, None, SamplingEvidence.UNKNOWN),
        (99, None, None, SamplingEvidence.UNKNOWN),  # unassigned algorithm: unknown
        (None, 1, 0, SamplingEvidence.UNSAMPLED),  # 305/306 without 304
        (None, 1, 5, SamplingEvidence.SAMPLED),
        (None, 4, 0, SamplingEvidence.UNSAMPLED),
        (None, 1, None, SamplingEvidence.UNKNOWN),  # skipped count unknown
        (None, None, 7, SamplingEvidence.SAMPLED),
        (None, None, 0, SamplingEvidence.UNKNOWN),
    ],
)
def test_flow_record_psamp_sampling_ies_304_305_306_classification(
    selector_algorithm, interval, space, expected
):
    parser = IpfixParser()
    # Use templates that omit the absent IEs so "present" is unambiguous.
    template_fields = [(1, 8), (8, 4), (12, 4)]
    record_values = []
    if selector_algorithm is not None:
        template_fields.append((304, 2))
        record_values.append(b.uint(selector_algorithm, 2))
    if interval is not None:
        template_fields.append((305, 4))
        record_values.append(b.uint(interval, 4))
    if space is not None:
        template_fields.append((306, 4))
        record_values.append(b.uint(space, 4))

    result = _feed(
        parser,
        b.message(
            b.template_set(256, template_fields),
            b.data_set(
                256,
                b.record(
                    b.uint(1000, 8),
                    b.ipv4("192.168.1.10"),
                    b.ipv4("203.0.113.20"),
                    *record_values,
                ),
            ),
        ),
    )

    assert result.records[0].sampling is expected


def test_deprecated_34_35_and_psamp_304_305_306_are_not_treated_as_equivalent():
    # 34=1 alone means "every packet" -> unsampled, while 305=1 without 306 is unknown.
    assert classify_sampling(SamplingIndicators(sampling_interval=1)) is SamplingEvidence.UNSAMPLED
    assert classify_sampling(SamplingIndicators(sampling_packet_interval=1)) is SamplingEvidence.UNKNOWN
    # 305=1, 306=0 is explicit "no packets skipped"; 34=1 with 35 present is still sampled.
    assert (
        classify_sampling(SamplingIndicators(sampling_packet_interval=1, sampling_packet_space=0))
        is SamplingEvidence.UNSAMPLED
    )
    assert (
        classify_sampling(SamplingIndicators(sampling_interval=1, sampling_algorithm=1))
        is SamplingEvidence.SAMPLED
    )
    # A sampled verdict always wins over unsampled/unknown evidence of the other family.
    assert (
        classify_sampling(
            SamplingIndicators(
                sampling_packet_interval=1, sampling_packet_space=0, sampling_interval=10
            )
        )
        is SamplingEvidence.SAMPLED
    )
    assert classify_sampling(None) is SamplingEvidence.UNKNOWN


def test_options_template_scope_and_options_data_record_are_preserved():
    parser = IpfixParser()
    fields = [(143, 4), (302, 8), (304, 2), (305, 4), (306, 4)]

    result = _feed(
        parser,
        b.message(
            b.options_template_set(OPTIONS_TEMPLATE_ID, fields, scope_field_count=2),
            b.data_set(
                OPTIONS_TEMPLATE_ID,
                b.record(
                    b.uint(7, 4),  # meteringProcessId scope
                    b.uint(42, 8),  # selectorId scope
                    b.uint(1, 2),
                    b.uint(1, 4),
                    b.uint(9, 4),
                ),
            ),
        ),
    )

    assert result.accepted is True
    assert result.diagnostics == ()
    assert result.records == ()
    assert len(result.options) == 1
    option = result.options[0]
    assert option.exporter == ExporterKey(ADDR, PORT, 0)
    assert option.template_id == OPTIONS_TEMPLATE_ID
    assert option.scope_field_count == 2
    assert option.scope_ies == (143, 302)
    assert dict(option.scope) == {143: 7, 302: 42}
    assert option.sampling == SamplingIndicators(
        selector_id=42,
        selector_algorithm=1,
        sampling_packet_interval=1,
        sampling_packet_space=9,
    )
    templates = {template.template_id: template for template in parser.templates(ExporterKey(ADDR, PORT, 0))}
    assert templates[OPTIONS_TEMPLATE_ID].scope_field_count == 2
    assert templates[OPTIONS_TEMPLATE_ID].is_options is True


def test_sampling_options_are_associated_with_exporter_and_observation_domain():
    parser = IpfixParser()
    first = _options_plus_flow(parser, odid=0, sequence_number=0, export_time=b.DEFAULT_EXPORT_TIME)
    assert first.records[0].sampling is SamplingEvidence.SAMPLED

    # Same exporter, different Observation Domain and its own template: no shared sampling state.
    other_domain = _feed(
        parser,
        b.message(
            b.template_set(256, FLOW_FIELDS),
            b.data_set(256, _flow_record(octets=500)),
            observation_domain_id=1,
            export_time=b.DEFAULT_EXPORT_TIME + 1,
        ),
        port=PORT,
    )
    assert other_domain.records[0].sampling is SamplingEvidence.UNKNOWN

    # Different exporter (source port), same Observation Domain: no shared sampling state.
    other_exporter = _feed(
        parser,
        b.message(
            b.template_set(256, FLOW_FIELDS),
            b.data_set(256, _flow_record(octets=500)),
            observation_domain_id=0,
            export_time=b.DEFAULT_EXPORT_TIME + 2,
        ),
        port=PORT + 1,
    )
    assert other_exporter.records[0].sampling is SamplingEvidence.UNKNOWN

    # A later flow in the original domain still gets the associated verdict.
    follow_up = _feed(
        parser,
        b.message(
            b.data_set(256, _flow_record(octets=700)),
            sequence_number=2,
            export_time=b.DEFAULT_EXPORT_TIME + 3,
        ),
    )
    assert follow_up.diagnostics == ()
    assert follow_up.records[0].sampling is SamplingEvidence.SAMPLED


def test_options_sampling_without_selector_applies_to_flows_with_any_selector():
    parser = IpfixParser()
    flow_fields = [(1, 8), (8, 4), (12, 4), (302, 8)]

    result = _feed(
        parser,
        b.message(
            b.options_template_set(OPTIONS_TEMPLATE_ID, METERING_OPTIONS_FIELDS, scope_field_count=1),
            b.data_set(
                OPTIONS_TEMPLATE_ID,
                _metering_options(alg=3, interval=0, space=0),  # random n-out-of-N: sampled
            ),
            b.template_set(256, flow_fields),
            b.data_set(
                256,
                b.record(
                    b.uint(1000, 8),
                    b.ipv4("192.168.1.10"),
                    b.ipv4("203.0.113.20"),
                    b.uint(999, 8),
                ),
            ),
        ),
    )

    record = result.records[0]
    assert record.selector_id == 999
    assert record.sampling is SamplingEvidence.SAMPLED


def test_selector_scoped_sampling_matches_only_its_selector_or_unknown_selector_flows():
    parser = IpfixParser()
    flow_fields = [(1, 8), (8, 4), (12, 4), (302, 8)]
    plain_fields = [(1, 8), (8, 4), (12, 4)]
    parser.handle_datagram(
        b.message(
            b.options_template_set(
                OPTIONS_TEMPLATE_ID, [(302, 8), (305, 4), (306, 4), (304, 2)], scope_field_count=1
            ),
            b.data_set(
                OPTIONS_TEMPLATE_ID,
                b.record(b.uint(7, 8), b.uint(1, 4), b.uint(1, 4), b.uint(1, 2)),
            ),
            b.template_set(256, flow_fields),
            b.template_set(257, plain_fields),
            export_time=b.DEFAULT_EXPORT_TIME,
        ),
        address=ADDR,
        port=PORT,
        now=NOW,
    )

    def flow(selector: int | None, *, export_time: int, sequence_number: int) -> SamplingEvidence:
        values = [b.uint(1000, 8), b.ipv4("192.168.1.10"), b.ipv4("203.0.113.20")]
        template_id = 257
        if selector is not None:
            values.append(b.uint(selector, 8))
            template_id = 256
        result = _feed(
            parser,
            b.message(
                b.data_set(template_id, b.record(*values)),
                sequence_number=sequence_number,
                export_time=export_time,
            ),
        )
        assert result.records[0].template_id == template_id
        return result.records[0].sampling

    # Matching selector -> sampled; a different known selector -> not affected.
    assert flow(7, export_time=b.DEFAULT_EXPORT_TIME + 1, sequence_number=1) is SamplingEvidence.SAMPLED
    assert flow(8, export_time=b.DEFAULT_EXPORT_TIME + 2, sequence_number=2) is SamplingEvidence.UNKNOWN
    # No selector in the flow record: the selector cannot be ruled out, so the domain is
    # conservatively marked sampled.
    assert flow(None, export_time=b.DEFAULT_EXPORT_TIME + 3, sequence_number=3) is SamplingEvidence.SAMPLED


def test_sampling_state_expires_and_is_refreshed_by_new_options_data():
    parser = IpfixParser(template_lifetime_seconds=10.0)
    first = _options_plus_flow(parser, now=NOW, sequence_number=0, export_time=b.DEFAULT_EXPORT_TIME)
    assert first.records[0].sampling is SamplingEvidence.SAMPLED
    assert first.diagnostics == ()

    # Refresh only the flow template before it expires; sampling state has its own lifetime.
    parser.handle_datagram(
        b.message(
            b.template_set(256, FLOW_FIELDS),
            sequence_number=2,
            export_time=b.DEFAULT_EXPORT_TIME + 5,
        ),
        address=ADDR,
        port=PORT,
        now=NOW + timedelta(seconds=5),
    )
    expired = _feed(
        parser,
        b.message(
            b.data_set(256, _flow_record(octets=200)),
            sequence_number=2,
            export_time=b.DEFAULT_EXPORT_TIME + 11,
        ),
        now=NOW + timedelta(seconds=11),
    )
    assert expired.diagnostics == ()
    assert expired.records[0].sampling is SamplingEvidence.UNKNOWN

    # A fresh options data record restores the sampling association.
    refreshed = _feed(
        parser,
        b.message(
            b.options_template_set(OPTIONS_TEMPLATE_ID, METERING_OPTIONS_FIELDS, scope_field_count=1),
            b.data_set(
                OPTIONS_TEMPLATE_ID,
                _metering_options(),
            ),
            b.template_set(256, FLOW_FIELDS),
            b.data_set(256, _flow_record(octets=300)),
            sequence_number=3,
            export_time=b.DEFAULT_EXPORT_TIME + 12,
        ),
        now=NOW + timedelta(seconds=12),
    )
    assert refreshed.diagnostics == ()
    assert refreshed.records[0].sampling is SamplingEvidence.SAMPLED


def test_options_template_withdrawal_clears_sampling_state():
    parser = IpfixParser()
    first = _options_plus_flow(parser, sequence_number=0, export_time=b.DEFAULT_EXPORT_TIME)
    assert first.records[0].sampling is SamplingEvidence.SAMPLED

    _feed(
        parser,
        b.message(
            b.withdrawal_set([OPTIONS_TEMPLATE_ID], set_id=b.OPTIONS_TEMPLATE_SET_ID),
            sequence_number=2,
            export_time=b.DEFAULT_EXPORT_TIME + 1,
        ),
    )
    after = _feed(
        parser,
        b.message(
            b.data_set(256, _flow_record(octets=400)),
            sequence_number=2,
            export_time=b.DEFAULT_EXPORT_TIME + 2,
        ),
    )
    assert after.diagnostics == ()
    assert after.records[0].sampling is SamplingEvidence.UNKNOWN


def test_options_template_redefinition_clears_sampling_state():
    parser = IpfixParser()
    first = _options_plus_flow(parser, sequence_number=0, export_time=b.DEFAULT_EXPORT_TIME)
    assert first.records[0].sampling is SamplingEvidence.SAMPLED

    redefined = _feed(
        parser,
        b.message(
            # Same options scope but different fields (no sampling IEs any more).
            b.options_template_set(
                OPTIONS_TEMPLATE_ID, [(143, 4), (400, 4)], scope_field_count=1
            ),
            sequence_number=2,
            export_time=b.DEFAULT_EXPORT_TIME + 1,
        ),
    )
    assert _codes(redefined) == ["template_redefined"]
    after = _feed(
        parser,
        b.message(
            b.data_set(256, _flow_record(octets=400)),
            sequence_number=2,
            export_time=b.DEFAULT_EXPORT_TIME + 2,
        ),
    )
    assert after.diagnostics == ()
    assert after.records[0].sampling is SamplingEvidence.UNKNOWN


def test_backward_sequence_keeps_templates_and_sampling_state():
    parser = IpfixParser()
    first = _options_plus_flow(parser, sequence_number=10, export_time=b.DEFAULT_EXPORT_TIME)
    assert first.records[0].sampling is SamplingEvidence.SAMPLED
    assert first.diagnostics == ()

    backward = _feed(
        parser,
        b.message(b.template_set(256, FLOW_FIELDS), sequence_number=1, export_time=b.DEFAULT_EXPORT_TIME + 1),
    )
    assert _codes(backward) == ["sequence_backward"]
    assert parser.template_ids(ExporterKey(ADDR, PORT, 0)) == [256, 300]

    after = _feed(
        parser,
        b.message(
            b.data_set(256, _flow_record(octets=500)),
            sequence_number=1,
            export_time=b.DEFAULT_EXPORT_TIME + 2,
        ),
    )
    assert after.diagnostics == ()
    assert after.records[0].octets == 500
    # The associated sampling options (metering process/domain scope) were not discarded.
    assert after.records[0].sampling is SamplingEvidence.SAMPLED


# --- RFC 5103 biflow safety ------------------------------------------------

REVERSE_PEN = 29305
BIFLOW_FIELDS = [
    (1, 8),
    (8, 4),
    (12, 4),
    (1, 8, REVERSE_PEN),  # reverse octet counter
    (8, 4, REVERSE_PEN),  # reverse source address
    (12, 4, REVERSE_PEN),  # reverse destination address
]


def test_biflow_reverse_pen_29305_records_are_rejected_with_diagnostic():
    parser = IpfixParser()

    result = _feed(
        parser,
        b.message(
            b.template_set(256, BIFLOW_FIELDS),
            b.data_set(
                256,
                b.record(
                    b.uint(1000, 8),
                    b.ipv4("192.168.1.10"),
                    b.ipv4("203.0.113.20"),
                    b.uint(9000, 8),
                    b.ipv4("203.0.113.20"),
                    b.ipv4("192.168.1.10"),
                ),
            ),
        ),
    )

    assert result.accepted is True
    assert result.records == ()
    assert result.options == ()
    assert _codes(result) == ["biflow_unsupported"]
    diagnostic = result.diagnostics[0]
    assert diagnostic.template_id == 256
    assert diagnostic.exporter == ExporterKey(ADDR, PORT, 0)
    assert "29305" in diagnostic.detail and "5103" in diagnostic.detail
    assert "biflow_unsupported" in [d.code for d in parser.diagnostics]
    # The template itself is still stored so refreshes/withdrawals are tracked normally.
    assert parser.template_ids(ExporterKey(ADDR, PORT, 0)) == [256]


def test_biflow_rejected_records_still_count_for_sequence_tracking():
    parser = IpfixParser()
    two_biflow_records = b.data_set(
        256,
        b.record(
            b.uint(1000, 8),
            b.ipv4("192.168.1.10"),
            b.ipv4("203.0.113.20"),
            b.uint(9000, 8),
            b.ipv4("203.0.113.20"),
            b.ipv4("192.168.1.10"),
        ),
        b.record(
            b.uint(2000, 8),
            b.ipv4("192.168.1.10"),
            b.ipv4("203.0.113.20"),
            b.uint(8000, 8),
            b.ipv4("203.0.113.20"),
            b.ipv4("192.168.1.10"),
        ),
    )

    first = _feed(
        parser,
        b.message(
            b.template_set(256, BIFLOW_FIELDS),
            two_biflow_records,
            sequence_number=0,
        ),
    )
    assert _codes(first) == ["biflow_unsupported"]
    assert first.records == ()

    follow_up = _feed(
        parser,
        b.message(
            b.template_set(257, FLOW_FIELDS),
            b.data_set(257, _flow_record(octets=500)),
            sequence_number=2,
            export_time=b.DEFAULT_EXPORT_TIME + 1,
        ),
    )
    assert follow_up.diagnostics == ()
    assert [record.octets for record in follow_up.records] == [500]


def test_biflow_does_not_leak_reverse_counters_or_sampling_into_records():
    parser = IpfixParser()

    result = _feed(
        parser,
        b.message(
            b.template_set(256, BIFLOW_FIELDS),
            b.data_set(
                256,
                # Forward bytes first, reverse octets second: neither becomes a flow record.
                b.record(
                    b.uint(111, 8),
                    b.ipv4("192.168.1.10"),
                    b.ipv4("203.0.113.20"),
                    b.uint(999999, 8),
                    b.ipv4("203.0.113.20"),
                    b.ipv4("192.168.1.10"),
                ),
            ),
        ),
    )

    assert result.accepted is True
    assert result.records == ()
    assert result.options == ()
    assert len(result.diagnostics) == 1
    assert result.diagnostics[0].code == "biflow_unsupported"


def test_enterprise_ie_with_other_pen_is_still_skipped_without_rejecting_the_record():
    parser = IpfixParser()
    fields = [(1, 8), (8, 4), (12, 4), (400, 4, 9999)]

    result = _feed(
        parser,
        b.message(
            b.template_set(256, fields),
            b.data_set(
                256,
                b.record(
                    b.uint(1000, 8),
                    b.ipv4("192.168.1.10"),
                    b.ipv4("203.0.113.20"),
                    b.uint(77, 4),
                ),
            ),
        ),
    )

    assert result.diagnostics == ()
    assert len(result.records) == 1
    assert result.records[0].octets == 1000
    assert result.records[0].sampling is SamplingEvidence.UNKNOWN

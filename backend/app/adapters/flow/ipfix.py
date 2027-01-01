"""IPFIX (RFC 7011) version 10 message parser, template store and exporter state.

Pure-Python decoder for IPFIX messages received over UDP (RFC 7011: Message Header,
Template Sets, Options Template Sets, Data Sets, templates, variable-length Information
Elements, template withdrawal, sequence numbers and Observation Domain IDs). It never
performs I/O and never raises because of a bad datagram: structural problems are rejected
and every anomaly is reported as an ``IpfixDiagnostic``.

Decoding rules for the supported standard Information Elements (enterprise-specific and
unknown IEs are skipped without disturbing record parsing; the first occurrence of an IE
in a template wins):

- ``octetDeltaCount`` (1) is the preferred byte counter (bytes since the previous export
  of this flow). ``octetTotalCount`` (85) is only used when no delta counter is present
  in the record; when both are present only the delta value is used. The two counters are
  NOT interchangeable: a total counter is cumulative for the flow lifetime, so an exporter
  that repeatedly exports the same total-counter flow can be counted more than once.
- ``packetDeltaCount`` (2) is preferred over ``packetTotalCount`` (86) in the same way.
- ``flowStartMilliseconds``/``flowEndMilliseconds`` (152/153) are preferred over
  ``flowStartSeconds``/``flowEndSeconds`` (150/151) when both are present.

Sampling and biflow safety:

- Sampling indicators are decoded from Flow Records and Options Data Records: deprecated
  ``samplingInterval`` (34) / ``samplingAlgorithm`` (35) and PSAMP ``selectorId`` (302) /
  ``selectorAlgorithm`` (304) / ``samplingPacketInterval`` (305) / ``samplingPacketSpace``
  (306). Each IE family is classified with its own semantics; see ``classify_sampling``.
  Options Data Records are kept (``OptionsRecord``) and sampling options are stored per
  exporter/Observation Domain, scoped by ``selectorId`` / ``meteringProcessId`` when present.
  Every FlowRecord carries the resulting ``sampling`` verdict; absence of sampling
  information yields ``SamplingEvidence.UNKNOWN``, never ``UNSAMPLED``.
- Templates containing RFC 5103 Reverse Information Elements (enterprise PEN 29305) are
  recorded, but their Data Sets are rejected with a ``biflow_unsupported`` diagnostic and
  produce no FlowRecords: reverse-direction counters are never silently treated as forward
  counters. Unidirectional IPFIX export is required.

Sequence numbers and template retention (RFC 7011 section 10.3.2):

- A sequence-number mismatch never deletes templates, sampling options or other exporter
  state. Diagnostics use explicit anomaly types: ``sequence_gap`` (sequence ahead of the
  expected count; ``missing_records`` is the difference, not a byte-loss measurement),
  ``sequence_mismatch`` (forward progress short of the expected count),
  ``sequence_repeated`` (sequence did not advance in a non-identical datagram) and
  ``sequence_backward`` (sequence appears behind the previous value). A backward or
  repeated value may be packet reordering, duplication, 32-bit wraparound or an exporter
  restart; a restart is never claimed to be confirmed from sequence numbers alone.
  Templates stay usable and are only removed by withdrawal, expiry or redefinition.
- The default numbering model is RFC 7011's exclusive cumulative count of all Data
  Records (Flow Records plus Options Data Records): the expected sequence of the next
  message is the previous sequence plus the previous message's Data Record count,
  modulo 2^32.
- Narrow Softflowd 1.1.x compatibility: Softflowd numbers its IPFIX sequence by the
  inclusive cumulative count of Flow Records (Options Data Records excluded). Per
  exporter/Observation Domain, and only when the first observed message's sequence equals
  its Flow Record count while containing an Options Data Record, the parser checks whether
  the next message follows that convention (previous sequence + current Flow Record
  count). If so, that sequence convention is used for that exporter's subsequent messages;
  otherwise RFC validation remains in force. The check is scoped to the observed stream,
  never to an IP address or port.

Templates are stored per exporter (source address, source UDP port, observation domain
ID) and never shared between exporters or domains. Template Sets are applied atomically:
a malformed Template Set is rejected as a whole.
"""

from __future__ import annotations

import hashlib
import ipaddress
import struct
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Literal

IPFIX_VERSION = 10
HEADER_LENGTH = 16
TEMPLATE_SET_ID = 2
OPTIONS_TEMPLATE_SET_ID = 3
MIN_TEMPLATE_ID = 256
VARIABLE_LENGTH = 65535
_SEQUENCE_MASK = 0xFFFFFFFF
_SEQUENCE_HALF = 0x80000000

_HEADER = struct.Struct("!HHIII")  # version, length, export time, sequence number, observation domain ID
_SET_HEADER = struct.Struct("!HH")  # set ID, set length
_TEMPLATE_HEADER = struct.Struct("!HH")  # template ID, field count
_SCOPE_COUNT = struct.Struct("!H")  # options templates: scope field count
_FIELD_SPECIFIER = struct.Struct("!HH")  # (enterprise bit | IE id), field length
_ENTERPRISE_NUMBER = struct.Struct("!I")
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

# Standard Information Elements decoded by this module (RFC 7012 / IANA IPFIX registry).
IE_OCTET_DELTA_COUNT = 1
IE_PACKET_DELTA_COUNT = 2
IE_PROTOCOL_IDENTIFIER = 4
IE_SOURCE_TRANSPORT_PORT = 7
IE_SOURCE_IPV4_ADDRESS = 8
IE_DESTINATION_TRANSPORT_PORT = 11
IE_DESTINATION_IPV4_ADDRESS = 12
IE_SOURCE_IPV6_ADDRESS = 27
IE_DESTINATION_IPV6_ADDRESS = 28
IE_OCTET_TOTAL_COUNT = 85
IE_PACKET_TOTAL_COUNT = 86
IE_FLOW_START_SECONDS = 150
IE_FLOW_END_SECONDS = 151
IE_FLOW_START_MILLISECONDS = 152
IE_FLOW_END_MILLISECONDS = 153

# Sampling-related IEs. Deprecated NetFlow-style (34/35) and PSAMP (304/305/306) are
# separate IE families with different semantics and are NOT treated as interchangeable.
IE_SAMPLING_INTERVAL = 34  # deprecated 1-in-N sampling rate (1 = every packet)
IE_SAMPLING_ALGORITHM = 35  # deprecated sampling algorithm (1 deterministic, 2 random)
IE_METERING_PROCESS_ID = 143  # options scope: identifies the metering process
IE_SELECTOR_ID = 302  # PSAMP selector identifier (scope or flow record)
IE_SELECTOR_ALGORITHM = 304  # PSAMP selector algorithm (1-4 sampling, 5-8 filtering)
IE_SAMPLING_PACKET_INTERVAL = 305  # PSAMP: consecutively sampled packets per interval
IE_SAMPLING_PACKET_SPACE = 306  # PSAMP: packets skipped between two sampling intervals

# RFC 5103: Reverse Information Elements are encoded with the enterprise bit set and this PEN.
REVERSE_INFORMATION_ELEMENT_PEN = 29305

# PSAMP selectorAlgorithm values (IANA "Packet Sampling (PSAMP) Parameters").
_PSAMP_SAMPLING_ALGORITHMS = frozenset({1, 2, 3, 4})  # systematic count/time, random n-of-N, uniform
_PSAMP_FILTERING_ALGORITHMS = frozenset({5, 6, 7, 8})  # property match / hash based filtering

# Options scope IEs this decoder preserves for sampling association.
_SCOPE_IE_IDS = frozenset({IE_METERING_PROCESS_ID, IE_SELECTOR_ID})

# Bound on stored sampling options per exporter.
_MAX_SAMPLING_ENTRIES = 64

_SUPPORTED_IE_IDS = frozenset(
    {
        IE_OCTET_DELTA_COUNT,
        IE_PACKET_DELTA_COUNT,
        IE_PROTOCOL_IDENTIFIER,
        IE_SOURCE_TRANSPORT_PORT,
        IE_SOURCE_IPV4_ADDRESS,
        IE_DESTINATION_TRANSPORT_PORT,
        IE_DESTINATION_IPV4_ADDRESS,
        IE_SOURCE_IPV6_ADDRESS,
        IE_DESTINATION_IPV6_ADDRESS,
        IE_OCTET_TOTAL_COUNT,
        IE_PACKET_TOTAL_COUNT,
        IE_FLOW_START_SECONDS,
        IE_FLOW_END_SECONDS,
        IE_FLOW_START_MILLISECONDS,
        IE_FLOW_END_MILLISECONDS,
        IE_SAMPLING_INTERVAL,
        IE_SAMPLING_ALGORITHM,
        IE_METERING_PROCESS_ID,
        IE_SELECTOR_ID,
        IE_SELECTOR_ALGORITHM,
        IE_SAMPLING_PACKET_INTERVAL,
        IE_SAMPLING_PACKET_SPACE,
    }
)


class IpfixMessageError(ValueError):
    """Raised internally when a datagram is not a structurally valid IPFIX message."""


class SamplingEvidence(str, Enum):
    """What the available evidence says about whether the exported counters were sampled."""

    UNKNOWN = "unknown"  # no evidence either way: must never be treated as exact
    UNSAMPLED = "unsampled"  # explicit evidence that no packets were skipped by sampling
    SAMPLED = "sampled"  # sampling indicated (in a record or an associated options record)


@dataclass(frozen=True, slots=True)
class SamplingIndicators:
    """Sampling-related IEs decoded from one Flow Record or Options Data Record."""

    sampling_interval: int | None = None  # 34: deprecated 1-in-N rate (1 = every packet)
    sampling_algorithm: int | None = None  # 35: deprecated algorithm selector
    selector_id: int | None = None  # 302
    selector_algorithm: int | None = None  # 304
    sampling_packet_interval: int | None = None  # 305
    sampling_packet_space: int | None = None  # 306


@dataclass(frozen=True, slots=True)
class ExporterKey:
    """Identity of one IPFIX export stream.

    RFC 7011 scopes Template IDs to the Transport Session and Observation Domain. For UDP
    this implementation uses the source address, the source UDP port and the Observation
    Domain ID from the message header.
    """

    address: str
    port: int
    observation_domain_id: int


@dataclass(frozen=True, slots=True)
class IpfixDiagnostic:
    """An anomaly or advisory produced while handling a datagram.

    Diagnostics are informational: a sequence gap reports a difference in record sequence
    numbers, never a byte-loss measurement.
    """

    code: str
    detail: str
    exporter: ExporterKey | None = None
    template_id: int | None = None
    sequence_number: int | None = None
    missing_records: int | None = None


@dataclass(frozen=True, slots=True)
class TemplateField:
    ie_id: int
    length: int  # VARIABLE_LENGTH (65535) marks a variable-length field (RFC 7011 section 7)
    enterprise: int | None = None  # Enterprise Number when the enterprise bit is set


@dataclass(frozen=True, slots=True)
class FlowTemplate:
    template_id: int
    fields: tuple[TemplateField, ...]
    is_options: bool = False
    scope_field_count: int | None = None  # options templates only; None for flow templates


@dataclass(frozen=True, slots=True)
class FlowRecord:
    """One decoded Data Record of a flow template.

    IPv4 and IPv6 addresses are canonical strings; IPv6 records are kept as decoded but are
    not classified or attributed by the IPv4-only IPFIX adapter. ``sampling`` is the verdict
    from the record's own sampling IEs plus any associated options-record sampling state;
    it defaults to ``SamplingEvidence.UNKNOWN``.
    """

    exporter: ExporterKey
    template_id: int
    source_ipv4: str | None = None
    destination_ipv4: str | None = None
    source_ipv6: str | None = None
    destination_ipv6: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: int | None = None
    octets: int | None = None
    octets_counter: Literal["octetDeltaCount", "octetTotalCount"] | None = None
    packets: int | None = None
    flow_start: datetime | None = None
    flow_end: datetime | None = None
    selector_id: int | None = None
    sampling_indicators: SamplingIndicators | None = None
    sampling: SamplingEvidence = SamplingEvidence.UNKNOWN


@dataclass(frozen=True, slots=True)
class OptionsRecord:
    """One decoded Data Record of an Options Template.

    The scope fields (first ``scope_field_count`` template fields) are preserved by IE id
    and, when they carry a decodable unsigned value (``meteringProcessId`` / ``selectorId``),
    by value. Option values relevant to sampling are decoded into ``sampling``.
    """

    exporter: ExporterKey
    template_id: int
    scope_field_count: int
    scope_ies: tuple[int, ...]
    scope: tuple[tuple[int, int], ...]  # (scope IE id, unsigned value); decodable scope fields
    sampling: SamplingIndicators | None = None


@dataclass(frozen=True, slots=True)
class DatagramResult:
    """Outcome of handling one datagram."""

    accepted: bool
    records: tuple[FlowRecord, ...] = ()
    diagnostics: tuple[IpfixDiagnostic, ...] = ()
    options: tuple[OptionsRecord, ...] = ()


@dataclass
class _StoredTemplate:
    template: FlowTemplate
    refreshed_at: datetime
    expires_at: datetime


@dataclass
class _SamplingEntry:
    selector_id: int | None
    metering_process_id: int | None
    template_id: int
    evidence: SamplingEvidence
    expires_at: datetime


@dataclass
class _ExporterState:
    templates: OrderedDict[int, _StoredTemplate] = field(default_factory=OrderedDict)
    sampling: OrderedDict[tuple[int | None, int | None], _SamplingEntry] = field(
        default_factory=OrderedDict
    )
    # "rfc" (exclusive cumulative Data Records), "candidate_inclusive_flow" (first message
    # looked like Softflowd numbering) or "inclusive_flow" (confirmed Softflowd-style
    # inclusive cumulative Flow Records, excluding Options Data Records).
    sequence_convention: str = "rfc"
    last_sequence: int | None = None
    last_record_count: int | None = None  # all Data Records (flow + options); None unknown
    last_flow_record_count: int | None = None
    last_export_time: int | None = None
    seen_fingerprints: deque = field(default_factory=deque)


# --- value decoding --------------------------------------------------------


def _decode_uint(raw: bytes | None) -> int | None:
    """Big-endian unsigned integer of 1..8 octets (reduced-size encoding included)."""
    if raw is None or not 1 <= len(raw) <= 8:
        return None
    return int.from_bytes(raw, "big")


def _decode_ipv4(raw: bytes | None) -> str | None:
    if raw is None or len(raw) != 4:
        return None
    return str(ipaddress.IPv4Address(raw))


def _decode_ipv6(raw: bytes | None) -> str | None:
    if raw is None or len(raw) != 16:
        return None
    return str(ipaddress.IPv6Address(raw))


def _decode_seconds(raw: bytes | None) -> datetime | None:
    if raw is None or len(raw) != 4:
        return None
    try:
        return _EPOCH + timedelta(seconds=int.from_bytes(raw, "big"))
    except (OverflowError, ValueError):
        return None


def _decode_milliseconds(raw: bytes | None) -> datetime | None:
    if raw is None or len(raw) != 8:
        return None
    try:
        return _EPOCH + timedelta(milliseconds=int.from_bytes(raw, "big"))
    except (OverflowError, ValueError):
        return None


def _decode_sampling(values: dict[int, bytes]) -> SamplingIndicators | None:
    """Decode sampling IEs from one record's raw field values; None when none are present."""
    indicators = SamplingIndicators(
        sampling_interval=_decode_uint(values.get(IE_SAMPLING_INTERVAL)),
        sampling_algorithm=_decode_uint(values.get(IE_SAMPLING_ALGORITHM)),
        selector_id=_decode_uint(values.get(IE_SELECTOR_ID)),
        selector_algorithm=_decode_uint(values.get(IE_SELECTOR_ALGORITHM)),
        sampling_packet_interval=_decode_uint(values.get(IE_SAMPLING_PACKET_INTERVAL)),
        sampling_packet_space=_decode_uint(values.get(IE_SAMPLING_PACKET_SPACE)),
    )
    if all(
        value is None
        for value in (
            indicators.sampling_interval,
            indicators.sampling_algorithm,
            indicators.selector_id,
            indicators.selector_algorithm,
            indicators.sampling_packet_interval,
            indicators.sampling_packet_space,
        )
    ):
        return None
    return indicators


def classify_sampling(indicators: SamplingIndicators | None) -> SamplingEvidence:
    """Classify one set of sampling indicators into a conservative sampling verdict.

    Deprecated IEs 34/35 and PSAMP IEs 304/305/306 are separate families with different
    semantics and are classified independently, then combined conservatively
    (any SAMPLED wins, then any UNKNOWN, then UNSAMPLED only when every verdict is UNSAMPLED):

    - ``samplingAlgorithm`` (35) present: SAMPLED. ``samplingInterval`` (34) == 1 without 35:
      UNSAMPLED; any other 34 value: SAMPLED.
    - ``selectorAlgorithm`` (304) in {1,2,3,4} (sampling): SAMPLED, except algorithm 1
      (systematic count-based) with ``samplingPacketInterval`` >= 1 and
      ``samplingPacketSpace`` == 0, which samples every packet: UNSAMPLED. Algorithms 5..8
      (filtering, not statistical sampling) yield no sampling verdict. Any other value is
      UNKNOWN.
    - ``samplingPacketInterval`` (305) + ``samplingPacketSpace`` (306) both present: UNSAMPLED
      iff space == 0 and interval >= 1, else SAMPLED. Only 305: UNKNOWN (the skipped packet
      count is unknown). Only 306: SAMPLED if non-zero, else UNKNOWN.
    - No indicators at all: UNKNOWN (absence of sampling information is not proof of
      unsampled export).
    """
    if indicators is None:
        return SamplingEvidence.UNKNOWN
    verdicts: list[SamplingEvidence] = []

    # Deprecated NetFlow-style sampling family (IEs 34/35).
    if indicators.sampling_algorithm is not None:
        verdicts.append(SamplingEvidence.SAMPLED)
    elif indicators.sampling_interval is not None:
        verdicts.append(
            SamplingEvidence.UNSAMPLED
            if indicators.sampling_interval == 1
            else SamplingEvidence.SAMPLED
        )

    # PSAMP selector algorithm (IE 304).
    alg = indicators.selector_algorithm
    if alg is not None:
        if alg in _PSAMP_SAMPLING_ALGORITHMS:
            if (
                alg == 1
                and indicators.sampling_packet_interval is not None
                and indicators.sampling_packet_interval >= 1
                and indicators.sampling_packet_space == 0
            ):
                verdicts.append(SamplingEvidence.UNSAMPLED)
            else:
                verdicts.append(SamplingEvidence.SAMPLED)
        elif alg not in _PSAMP_FILTERING_ALGORITHMS:
            verdicts.append(SamplingEvidence.UNKNOWN)

    # PSAMP packet interval/space (IEs 305/306).
    interval = indicators.sampling_packet_interval
    space = indicators.sampling_packet_space
    if interval is not None and space is not None:
        verdicts.append(
            SamplingEvidence.UNSAMPLED
            if space == 0 and interval >= 1
            else SamplingEvidence.SAMPLED
        )
    elif interval is not None:
        verdicts.append(SamplingEvidence.UNKNOWN)
    elif space is not None:
        verdicts.append(
            SamplingEvidence.SAMPLED if space != 0 else SamplingEvidence.UNKNOWN
        )

    return _combine_evidence(verdicts)


def _combine_evidence(verdicts: list[SamplingEvidence]) -> SamplingEvidence:
    """Combine independent sampling verdicts conservatively."""
    if not verdicts:
        return SamplingEvidence.UNKNOWN
    if SamplingEvidence.SAMPLED in verdicts:
        return SamplingEvidence.SAMPLED
    if SamplingEvidence.UNKNOWN in verdicts:
        return SamplingEvidence.UNKNOWN
    return SamplingEvidence.UNSAMPLED


def _build_record(exporter: ExporterKey, template_id: int, values: dict[int, bytes]) -> FlowRecord:
    delta_octets = _decode_uint(values.get(IE_OCTET_DELTA_COUNT))
    total_octets = _decode_uint(values.get(IE_OCTET_TOTAL_COUNT))
    if delta_octets is not None:
        octets, octets_counter = delta_octets, "octetDeltaCount"
    elif total_octets is not None:
        octets, octets_counter = total_octets, "octetTotalCount"
    else:
        octets, octets_counter = None, None

    delta_packets = _decode_uint(values.get(IE_PACKET_DELTA_COUNT))
    total_packets = _decode_uint(values.get(IE_PACKET_TOTAL_COUNT))
    packets = delta_packets if delta_packets is not None else total_packets

    flow_start = _decode_milliseconds(values.get(IE_FLOW_START_MILLISECONDS))
    if flow_start is None:
        flow_start = _decode_seconds(values.get(IE_FLOW_START_SECONDS))
    flow_end = _decode_milliseconds(values.get(IE_FLOW_END_MILLISECONDS))
    if flow_end is None:
        flow_end = _decode_seconds(values.get(IE_FLOW_END_SECONDS))

    indicators = _decode_sampling(values)
    return FlowRecord(
        exporter=exporter,
        template_id=template_id,
        source_ipv4=_decode_ipv4(values.get(IE_SOURCE_IPV4_ADDRESS)),
        destination_ipv4=_decode_ipv4(values.get(IE_DESTINATION_IPV4_ADDRESS)),
        source_ipv6=_decode_ipv6(values.get(IE_SOURCE_IPV6_ADDRESS)),
        destination_ipv6=_decode_ipv6(values.get(IE_DESTINATION_IPV6_ADDRESS)),
        source_port=_decode_uint(values.get(IE_SOURCE_TRANSPORT_PORT)),
        destination_port=_decode_uint(values.get(IE_DESTINATION_TRANSPORT_PORT)),
        protocol=_decode_uint(values.get(IE_PROTOCOL_IDENTIFIER)),
        octets=octets,
        octets_counter=octets_counter,
        packets=packets,
        flow_start=flow_start,
        flow_end=flow_end,
        selector_id=indicators.selector_id if indicators is not None else None,
        sampling_indicators=indicators,
        sampling=classify_sampling(indicators),
    )


# --- parser -----------------------------------------------------------------


class IpfixParser:
    """Stateful IPFIX v10 decoder: templates per exporter, sequence tracking, diagnostics.

    Bounded memory: exporter state is an LRU of ``max_exporters``; each exporter keeps at
    most ``max_templates_per_exporter`` templates (least recently refreshed evicted) and
    remembers the last ``duplicate_window`` datagram fingerprints; the diagnostic history
    is a bounded deque.
    """

    def __init__(
        self,
        *,
        template_lifetime_seconds: float = 1800.0,
        max_exporters: int = 256,
        max_templates_per_exporter: int = 512,
        duplicate_window: int = 64,
        max_diagnostics: int = 200,
    ) -> None:
        if template_lifetime_seconds <= 0:
            raise ValueError("template_lifetime_seconds must be positive")
        if max_exporters < 1 or max_templates_per_exporter < 1 or max_diagnostics < 1:
            raise ValueError("limits must be at least 1")
        if duplicate_window < 0:
            raise ValueError("duplicate_window must not be negative")
        self._template_lifetime = timedelta(seconds=template_lifetime_seconds)
        self._max_exporters = max_exporters
        self._max_templates = max_templates_per_exporter
        self._duplicate_window = duplicate_window
        self._exporters: OrderedDict[ExporterKey, _ExporterState] = OrderedDict()
        self._diagnostics: deque[IpfixDiagnostic] = deque(maxlen=max_diagnostics)

    # -- inspection ---------------------------------------------------------

    @property
    def diagnostics(self) -> list[IpfixDiagnostic]:
        """Recent diagnostics (also returned per datagram in ``DatagramResult``)."""
        return list(self._diagnostics)

    @property
    def exporter_count(self) -> int:
        return len(self._exporters)

    def template_ids(self, exporter: ExporterKey) -> list[int]:
        """Template IDs currently stored for an exporter (unexpired or not yet checked)."""
        state = self._exporters.get(exporter)
        return sorted(state.templates) if state is not None else []

    def templates(self, exporter: ExporterKey) -> list[FlowTemplate]:
        """Stored template definitions for an exporter (inspection helper)."""
        state = self._exporters.get(exporter)
        return [stored.template for stored in state.templates.values()] if state is not None else []

    # -- public entry point -------------------------------------------------

    def handle_datagram(
        self, data: bytes, *, address: str, port: int, now: datetime | None = None
    ) -> DatagramResult:
        """Decode one datagram. Never raises for malformed input; see ``DatagramResult``."""
        stamp = now if now is not None else datetime.now(timezone.utc)
        diagnostics: list[IpfixDiagnostic] = []

        def emit(
            code: str,
            detail: str,
            *,
            exporter: ExporterKey | None = None,
            template_id: int | None = None,
            sequence_number: int | None = None,
            missing_records: int | None = None,
        ) -> None:
            diagnostic = IpfixDiagnostic(
                code=code,
                detail=detail,
                exporter=exporter,
                template_id=template_id,
                sequence_number=sequence_number,
                missing_records=missing_records,
            )
            diagnostics.append(diagnostic)
            self._diagnostics.append(diagnostic)

        def reject(code: str, detail: str, *, exporter: ExporterKey | None = None) -> DatagramResult:
            emit(code, detail, exporter=exporter)
            return DatagramResult(accepted=False, diagnostics=tuple(diagnostics))

        # 1. Message header and message framing (rejected atomically: no state changes).
        if len(data) < HEADER_LENGTH:
            return reject(
                "truncated_header",
                f"datagram of {len(data)} bytes is shorter than the {HEADER_LENGTH}-byte IPFIX header",
            )
        version, declared_length, export_time, sequence_number, domain_id = _HEADER.unpack_from(data, 0)
        exporter = ExporterKey(address=address, port=port, observation_domain_id=domain_id)
        if version != IPFIX_VERSION:
            return reject(
                "invalid_version",
                f"IPFIX version {version} is not supported (expected {IPFIX_VERSION})",
                exporter=exporter,
            )
        if declared_length != len(data):
            return reject(
                "invalid_message_length",
                f"message length field is {declared_length} but the datagram has {len(data)} bytes",
                exporter=exporter,
            )
        try:
            sets = _split_sets(data, HEADER_LENGTH, declared_length)
        except IpfixMessageError as exc:
            return reject("malformed_message", str(exc), exporter=exporter)

        # 2. Exporter state, exact-duplicate suppression and sequence diagnostics.
        state = self._exporter_state(exporter, emit)
        fingerprint = (sequence_number, export_time, hashlib.blake2b(data, digest_size=16).digest())
        if fingerprint in state.seen_fingerprints:
            emit(
                "duplicate_datagram",
                "identical datagram already processed (same sequence number, export time and content); ignored",
                exporter=exporter,
                sequence_number=sequence_number,
            )
            return DatagramResult(accepted=False, diagnostics=tuple(diagnostics))
        state.seen_fingerprints.append(fingerprint)

        # 3. Apply Sets in message order (Template Sets/withdrawals take effect immediately).
        records: list[FlowRecord] = []
        options: list[OptionsRecord] = []
        record_count: int | None = 0
        flow_record_count: int | None = 0
        option_record_count: int | None = 0
        for set_id, payload in sets:
            if set_id == TEMPLATE_SET_ID:
                self._handle_template_set(exporter, state, payload, is_options=False, now=stamp, emit=emit)
            elif set_id == OPTIONS_TEMPLATE_SET_ID:
                self._handle_template_set(exporter, state, payload, is_options=True, now=stamp, emit=emit)
            elif set_id >= MIN_TEMPLATE_ID:
                template = self._template_for_data(exporter, state, set_id, now=stamp, emit=emit)
                if template is None:
                    # Record counts unknown: sequence validation becomes advisory.
                    record_count = flow_record_count = option_record_count = None
                    continue
                set_records, set_options, count, ok = self._decode_data_set(
                    exporter, template, payload, emit
                )
                if not ok:
                    record_count = flow_record_count = option_record_count = None
                    continue
                for option_record in set_options:
                    self._register_sampling_options(state, option_record, now=stamp)
                options.extend(set_options)
                for record in set_records:
                    evidence = self._sampling_verdict(state, record, now=stamp)
                    records.append(replace(record, sampling=evidence))
                if template.is_options:
                    if option_record_count is not None:
                        option_record_count += count
                elif flow_record_count is not None:
                    flow_record_count += count
                if record_count is not None:
                    record_count += count
            else:
                # Set IDs 0, 1 and 4..255 are reserved (RFC 7011 section 3.3.2): ignore forward-compatibly.
                emit("reserved_set_id", f"set ID {set_id} is reserved and was ignored", exporter=exporter)

        # Sequence diagnostics never discard templates or sampling state (see _handle_sequence).
        self._handle_sequence(
            state,
            exporter,
            sequence_number,
            flow_records=flow_record_count,
            options_records=option_record_count,
            total_records=record_count,
            emit=emit,
        )
        state.last_sequence = sequence_number
        state.last_record_count = record_count
        state.last_flow_record_count = flow_record_count
        state.last_export_time = export_time
        return DatagramResult(
            accepted=True,
            records=tuple(records),
            diagnostics=tuple(diagnostics),
            options=tuple(options),
        )

    # -- exporter and template state ----------------------------------------

    def _exporter_state(
        self, exporter: ExporterKey, emit: Callable[..., None]
    ) -> _ExporterState:
        state = self._exporters.get(exporter)
        if state is not None:
            self._exporters.move_to_end(exporter)
            return state
        state = _ExporterState(seen_fingerprints=deque(maxlen=self._duplicate_window))
        self._exporters[exporter] = state
        while len(self._exporters) > self._max_exporters:
            evicted_key, _ = self._exporters.popitem(last=False)
            emit(
                "exporter_evicted",
                f"exporter limit ({self._max_exporters}) reached; dropped state of "
                f"{evicted_key.address}:{evicted_key.port} domain {evicted_key.observation_domain_id}",
                exporter=evicted_key,
            )
        return state

    def _handle_sequence(
        self,
        state: _ExporterState,
        exporter: ExporterKey,
        sequence_number: int,
        *,
        flow_records: int | None,
        options_records: int | None,
        total_records: int | None,
        emit: Callable[..., None],
    ) -> None:
        """Emit explicit sequence diagnostics; never delete templates or sampling state.

        The default expectation is RFC 7011 section 10.3.2 UDP semantics: the previous
        sequence plus the previous message's Data Record count (Flow plus Options Data
        Records), modulo 2^32. A narrow per-exporter compatibility convention covers
        Softflowd 1.1.x inclusive cumulative Flow-Record numbering (Options Data Records
        excluded); see the module docstring. Restart is never confirmed from the sequence
        number alone.
        """
        previous = state.last_sequence
        if previous is None:
            # First observed message: Softflowd-style numbering starts with sequence equal to
            # its Flow Record count and sends Options Data Records alongside.
            if (
                flow_records is not None
                and options_records is not None
                and options_records > 0
                and sequence_number == flow_records
            ):
                state.sequence_convention = "candidate_inclusive_flow"
            else:
                state.sequence_convention = "rfc"
            return

        if state.sequence_convention == "inclusive_flow":
            self._check_inclusive_flow_sequence(
                exporter, previous, sequence_number, flow_records, emit
            )
            return

        previous_total = state.last_record_count
        if previous_total is not None:
            expected_rfc = (previous + previous_total) & _SEQUENCE_MASK
            if sequence_number == expected_rfc:
                state.sequence_convention = "rfc"
                return
            if state.sequence_convention == "candidate_inclusive_flow" and flow_records is not None:
                # Only a sequence behind (not ahead of) the RFC expectation can come from the
                # inclusive flow-record convention; an RFC forward gap stays a gap.
                back_from_rfc = (expected_rfc - sequence_number) & _SEQUENCE_MASK
                if 0 < back_from_rfc < _SEQUENCE_HALF:
                    expected_inclusive = (previous + flow_records) & _SEQUENCE_MASK
                    ahead = (sequence_number - expected_inclusive) & _SEQUENCE_MASK
                    if ahead == 0:
                        state.sequence_convention = "inclusive_flow"
                        return
                    if ahead < _SEQUENCE_HALF:
                        state.sequence_convention = "inclusive_flow"
                        self._emit_sequence_gap(
                            exporter, sequence_number, expected_inclusive, ahead, emit
                        )
                        return
            # A message whose sequence equals its Flow Record count with Options Data Records
            # present is a Softflowd-style stream start (initial message or exporter restart).
            if (
                flow_records is not None
                and options_records is not None
                and options_records > 0
                and sequence_number == flow_records
            ):
                state.sequence_convention = "candidate_inclusive_flow"
            else:
                state.sequence_convention = "rfc"
            self._emit_sequence_anomaly(exporter, previous, sequence_number, expected_rfc, emit)
            return

        # Previous record counts are unknown (a set was skipped/malformed/expired): only a
        # clear backward jump is reportable, and it is ambiguous rather than a restart.
        delta = (sequence_number - previous) & _SEQUENCE_MASK
        if 0 < delta < _SEQUENCE_HALF:
            return
        if delta >= _SEQUENCE_HALF:
            self._emit_sequence_backward(exporter, previous, sequence_number, emit)

    def _check_inclusive_flow_sequence(
        self,
        exporter: ExporterKey,
        previous: int,
        sequence_number: int,
        flow_records: int | None,
        emit: Callable[..., None],
    ) -> None:
        if flow_records is None:
            delta = (sequence_number - previous) & _SEQUENCE_MASK
            if delta >= _SEQUENCE_HALF:
                self._emit_sequence_backward(exporter, previous, sequence_number, emit)
            return
        expected = (previous + flow_records) & _SEQUENCE_MASK
        if sequence_number == expected:
            return
        self._emit_sequence_anomaly(exporter, previous, sequence_number, expected, emit)

    def _emit_sequence_anomaly(
        self,
        exporter: ExporterKey,
        previous: int,
        sequence_number: int,
        expected: int,
        emit: Callable[..., None],
    ) -> None:
        forward = (sequence_number - expected) & _SEQUENCE_MASK
        if 0 < forward < _SEQUENCE_HALF:
            self._emit_sequence_gap(exporter, sequence_number, expected, forward, emit)
            return
        if forward == 0:
            return
        previous_delta = (sequence_number - previous) & _SEQUENCE_MASK
        if previous_delta == 0:
            emit(
                "sequence_repeated",
                f"sequence number {sequence_number} did not advance from the previous message but "
                "the datagram is not an exact duplicate; it may be duplication, reordering or an "
                "exporter restart (a restart is not confirmed by sequence numbers alone); stored "
                "templates retained",
                exporter=exporter,
                sequence_number=sequence_number,
            )
        elif previous_delta < _SEQUENCE_HALF:
            emit(
                "sequence_mismatch",
                f"sequence number is {sequence_number}, ahead of the previous sequence {previous} but "
                f"short of the expected {expected}; not treated as an exporter restart and stored "
                "templates retained (possible sequence-numbering convention or record-count "
                "discrepancy; sequence diagnostics only)",
                exporter=exporter,
                sequence_number=sequence_number,
            )
        else:
            self._emit_sequence_backward(exporter, previous, sequence_number, emit)

    def _emit_sequence_gap(
        self,
        exporter: ExporterKey,
        sequence_number: int,
        expected: int,
        missing: int,
        emit: Callable[..., None],
    ) -> None:
        emit(
            "sequence_gap",
            f"sequence number is {sequence_number}, expected {expected}: about {missing} data "
            "Records were not observed (sequence diagnostics only; not a byte-loss measurement)",
            exporter=exporter,
            sequence_number=sequence_number,
            missing_records=missing,
        )

    def _emit_sequence_backward(
        self,
        exporter: ExporterKey,
        previous: int,
        sequence_number: int,
        emit: Callable[..., None],
    ) -> None:
        emit(
            "sequence_backward",
            f"sequence number went backwards from {previous} to {sequence_number}; it may be "
            "packet reordering, duplication, 32-bit wraparound or an exporter restart (a restart "
            "is not confirmed by sequence numbers alone); stored templates retained",
            exporter=exporter,
            sequence_number=sequence_number,
        )

    def _handle_template_set(
        self,
        exporter: ExporterKey,
        state: _ExporterState,
        payload: bytes,
        *,
        is_options: bool,
        now: datetime,
        emit: Callable[..., None],
    ) -> None:
        kind = "options template" if is_options else "template"
        try:
            operations = _parse_template_records(payload, is_options=is_options)
        except IpfixMessageError as exc:
            emit(
                "malformed_template_set",
                f"{kind} set rejected: {exc}",
                exporter=exporter,
            )
            return

        for operation in operations:
            if operation[0] == "withdraw":
                self._withdraw_template(exporter, state, operation[1], is_options=is_options, emit=emit)
                continue
            template: FlowTemplate = operation[1]
            existing = state.templates.get(template.template_id)
            if (
                existing is not None
                and existing.template.fields == template.fields
                and existing.template.is_options == template.is_options
                and existing.template.scope_field_count == template.scope_field_count
            ):
                # Identical retransmission / refresh: extend lifetime, no diagnostic.
                existing.refreshed_at = now
                existing.expires_at = now + self._template_lifetime
                state.templates.move_to_end(template.template_id)
                continue
            if existing is not None:
                # RFC 7011 section 8.1: redefinition without withdrawal makes interpretation
                # ambiguous; replace the definition and report it.
                emit(
                    "template_redefined",
                    f"template {template.template_id} was redefined without withdrawal; replacing the stored definition",
                    exporter=exporter,
                    template_id=template.template_id,
                )
            else:
                while len(state.templates) >= self._max_templates:
                    evicted_id, _ = state.templates.popitem(last=False)
                    emit(
                        "template_evicted",
                        f"template limit ({self._max_templates}) reached; evicted template {evicted_id}",
                        exporter=exporter,
                        template_id=evicted_id,
                    )
            # A (re)defined options template invalidates any sampling state it used to carry.
            state.templates[template.template_id] = _StoredTemplate(
                template=template, refreshed_at=now, expires_at=now + self._template_lifetime
            )
            state.templates.move_to_end(template.template_id)
            self._drop_sampling_for_template(state, template.template_id)

    def _withdraw_template(
        self,
        exporter: ExporterKey,
        state: _ExporterState,
        template_id: int,
        *,
        is_options: bool,
        emit: Callable[..., None],
    ) -> None:
        if (template_id == TEMPLATE_SET_ID and not is_options) or (
            template_id == OPTIONS_TEMPLATE_SET_ID and is_options
        ):
            doomed = [
                tid
                for tid, stored in state.templates.items()
                if stored.template.is_options is is_options
            ]
            if not doomed:
                emit(
                    "unknown_template_withdrawal",
                    f"all-{'options ' if is_options else ''}templates withdrawal received but nothing is stored; ignored",
                    exporter=exporter,
                )
                return
            for tid in doomed:
                del state.templates[tid]
                self._drop_sampling_for_template(state, tid)
                emit(
                    "template_withdrawn",
                    f"template {tid} withdrawn (all-{'options ' if is_options else ''}templates withdrawal)",
                    exporter=exporter,
                    template_id=tid,
                )
            return
        stored = state.templates.get(template_id)
        if template_id < MIN_TEMPLATE_ID or stored is None or stored.template.is_options is not is_options:
            # RFC 7011 section 8.1: ignore and report withdrawals for unknown templates.
            emit(
                "unknown_template_withdrawal",
                f"withdrawal for unknown {'options ' if is_options else ''}template {template_id}; ignored",
                exporter=exporter,
                template_id=template_id,
            )
            return
        del state.templates[template_id]
        self._drop_sampling_for_template(state, template_id)
        emit(
            "template_withdrawn",
            f"template {template_id} withdrawn",
            exporter=exporter,
            template_id=template_id,
        )

    def _template_for_data(
        self,
        exporter: ExporterKey,
        state: _ExporterState,
        template_id: int,
        *,
        now: datetime,
        emit: Callable[..., None],
    ) -> FlowTemplate | None:
        stored = state.templates.get(template_id)
        if stored is None:
            emit(
                "missing_template",
                f"data set references template {template_id}, which is not known for this exporter and "
                "observation domain; set skipped",
                exporter=exporter,
                template_id=template_id,
            )
            return None
        if now >= stored.expires_at:
            del state.templates[template_id]
            emit(
                "expired_template",
                f"template {template_id} was not refreshed within its lifetime; set skipped",
                exporter=exporter,
                template_id=template_id,
            )
            return None
        return stored.template

    # -- sampling state -----------------------------------------------------

    def _register_sampling_options(
        self, state: _ExporterState, record: OptionsRecord, *, now: datetime
    ) -> None:
        """Store an options record's sampling verdict for this exporter/Observation Domain."""
        indicators = record.sampling
        if indicators is None:
            return
        scope = dict(record.scope)
        # selectorId may be a scope IE or an option value; meteringProcessId is scope only.
        selector_id = scope.get(IE_SELECTOR_ID, indicators.selector_id)
        metering_process_id = scope.get(IE_METERING_PROCESS_ID)
        key = (selector_id, metering_process_id)
        state.sampling[key] = _SamplingEntry(
            selector_id=selector_id,
            metering_process_id=metering_process_id,
            template_id=record.template_id,
            evidence=classify_sampling(indicators),
            expires_at=now + self._template_lifetime,
        )
        state.sampling.move_to_end(key)
        while len(state.sampling) > _MAX_SAMPLING_ENTRIES:
            state.sampling.popitem(last=False)

    def _drop_sampling_for_template(self, state: _ExporterState, template_id: int) -> None:
        for key in [k for k, entry in state.sampling.items() if entry.template_id == template_id]:
            del state.sampling[key]

    def _sampling_verdict(
        self, state: _ExporterState, record: FlowRecord, *, now: datetime
    ) -> SamplingEvidence:
        """Combine a flow record's own sampling IEs with associated, unexpired options state.

        Association rules: options entries without a selectorId apply to every flow of the
        exporter/Observation Domain; entries with a selectorId apply to flows whose record
        carries the same selectorId. A flow record without a selectorId is conservatively
        marked SAMPLED by any SAMPLED selector-scoped entry, since it cannot be shown to be
        outside that selector.
        """
        for key in [k for k, entry in state.sampling.items() if now >= entry.expires_at]:
            del state.sampling[key]
        verdicts: list[SamplingEvidence] = []
        if record.sampling_indicators is not None:
            verdicts.append(classify_sampling(record.sampling_indicators))
        for entry in state.sampling.values():
            if entry.selector_id is None:
                verdicts.append(entry.evidence)
            elif record.selector_id is not None:
                if entry.selector_id == record.selector_id:
                    verdicts.append(entry.evidence)
            elif entry.evidence is SamplingEvidence.SAMPLED:
                verdicts.append(entry.evidence)
        return _combine_evidence(verdicts)

    # -- data set decoding --------------------------------------------------

    def _decode_data_set(
        self,
        exporter: ExporterKey,
        template: FlowTemplate,
        payload: bytes,
        emit: Callable[..., None],
    ) -> tuple[list[FlowRecord], list[OptionsRecord], int, bool]:
        """Decode all records of one Data Set.

        Returns ``(flow records, options records, record count, ok)``. On a malformed set all
        records of that set are discarded. Records of a template containing RFC 5103 Reverse
        Information Elements (enterprise PEN 29305) are counted for sequence tracking but
        rejected with a ``biflow_unsupported`` diagnostic and produce no output records.
        """
        fields = template.fields
        minimum_record_length = sum(
            1 if field.length == VARIABLE_LENGTH else field.length for field in fields
        )
        total = len(payload)
        offset = 0
        records: list[FlowRecord] = []
        options: list[OptionsRecord] = []
        count = 0
        has_reverse_ie = any(
            field.enterprise == REVERSE_INFORMATION_ELEMENT_PEN for field in fields
        )
        scope_field_count = template.scope_field_count or 0

        def malformed(
            reason: str,
        ) -> tuple[list[FlowRecord], list[OptionsRecord], int, bool]:
            emit(
                "malformed_data_set",
                f"data set for template {template.template_id} rejected: {reason}",
                exporter=exporter,
                template_id=template.template_id,
            )
            return [], [], 0, False

        while offset < total:
            if total - offset < minimum_record_length:
                # Shorter than any record: only zero padding is allowed here (RFC 7011 section 3.3.1).
                if any(payload[offset:]):
                    return malformed(f"{total - offset} trailing non-zero octets")
                break
            values: dict[int, bytes] = {}
            scope_ies: list[int] = []
            scope_values: dict[int, int] = {}
            for index, field in enumerate(fields):
                if field.length == VARIABLE_LENGTH:
                    if offset >= total:
                        return malformed("truncated variable-length field header")
                    first = payload[offset]
                    offset += 1
                    if first < 255:
                        length = first
                    else:
                        if offset + 2 > total:
                            return malformed("truncated variable-length field length")
                        length = int.from_bytes(payload[offset:offset + 2], "big")
                        offset += 2
                else:
                    length = field.length
                if offset + length > total:
                    return malformed("record extends beyond the data set")
                raw = payload[offset:offset + length]
                offset += length
                if template.is_options and index < scope_field_count and field.enterprise is None:
                    scope_ies.append(field.ie_id)
                    decoded = _decode_uint(raw)
                    if decoded is not None and field.ie_id not in scope_values:
                        scope_values[field.ie_id] = decoded
                if (
                    field.enterprise is None
                    and field.ie_id in _SUPPORTED_IE_IDS
                    and field.ie_id not in values
                ):
                    values[field.ie_id] = raw  # first occurrence of an IE wins
            count += 1
            if template.is_options:
                options.append(
                    OptionsRecord(
                        exporter=exporter,
                        template_id=template.template_id,
                        scope_field_count=scope_field_count,
                        scope_ies=tuple(scope_ies),
                        scope=tuple(scope_values.items()),
                        sampling=_decode_sampling(values),
                    )
                )
            elif not has_reverse_ie:
                records.append(_build_record(exporter, template.template_id, values))
        if has_reverse_ie:
            emit(
                "biflow_unsupported",
                f"data set for template {template.template_id} contains RFC 5103 Reverse "
                f"Information Elements (PEN {REVERSE_INFORMATION_ELEMENT_PEN}); {count} biflow "
                "record(s) rejected: reverse-direction counters cannot be interpreted safely "
                "(export unidirectional flows)",
                exporter=exporter,
                template_id=template.template_id,
            )
            return [], [], count, True
        return records, options, count, True


def _split_sets(data: bytes, start: int, end: int) -> list[tuple[int, bytes]]:
    """Validate set framing for the whole message; returns (set ID, payload) pairs."""
    sets: list[tuple[int, bytes]] = []
    offset = start
    while offset < end:
        if end - offset < _SET_HEADER.size:
            raise IpfixMessageError(f"truncated set header at offset {offset}")
        set_id, set_length = _SET_HEADER.unpack_from(data, offset)
        if set_length < _SET_HEADER.size:
            raise IpfixMessageError(f"set {set_id} at offset {offset} has invalid length {set_length}")
        if offset + set_length > end:
            raise IpfixMessageError(
                f"set {set_id} at offset {offset} extends beyond the message "
                f"({offset + set_length} > {end})"
            )
        sets.append((set_id, data[offset + _SET_HEADER.size : offset + set_length]))
        offset += set_length
    return sets


def _parse_template_records(
    payload: bytes, *, is_options: bool
) -> list[tuple[str, Any]]:
    """Parse all records of a Template Set (or Options Template Set) into operations.

    Returns ``("define", FlowTemplate)`` and ``("withdraw", template_id)`` items. Raises
    ``IpfixMessageError`` when any record is malformed so the whole set can be rejected.
    """
    operations: list[tuple[str, Any]] = []
    offset = 0
    size = len(payload)
    while offset < size:
        if size - offset < _TEMPLATE_HEADER.size:
            if any(payload[offset:]):  # Template Sets are 4-octet aligned: only zero padding may remain
                raise IpfixMessageError(f"{size - offset} trailing non-zero octets")
            break
        template_id, field_count = _TEMPLATE_HEADER.unpack_from(payload, offset)
        offset += _TEMPLATE_HEADER.size

        if field_count == 0:  # Template Withdrawal (RFC 7011 section 8.1)
            operations.append(("withdraw", template_id))
            continue

        if not MIN_TEMPLATE_ID <= template_id <= 0xFFFF:
            raise IpfixMessageError(f"template ID {template_id} is reserved for a template record")
        if is_options:
            if size - offset < _SCOPE_COUNT.size:
                raise IpfixMessageError(f"truncated options template header for template {template_id}")
            (scope_field_count,) = _SCOPE_COUNT.unpack_from(payload, offset)
            offset += _SCOPE_COUNT.size
            if scope_field_count == 0 or scope_field_count > field_count:
                raise IpfixMessageError(
                    f"invalid scope field count {scope_field_count} for options template {template_id}"
                )
        else:
            scope_field_count = None

        fields: list[TemplateField] = []
        for _ in range(field_count):
            if size - offset < _FIELD_SPECIFIER.size:
                raise IpfixMessageError(f"truncated field specifier in template {template_id}")
            spec, field_length = _FIELD_SPECIFIER.unpack_from(payload, offset)
            offset += _FIELD_SPECIFIER.size
            enterprise: int | None = None
            if spec & 0x8000:
                if size - offset < _ENTERPRISE_NUMBER.size:
                    raise IpfixMessageError(f"truncated enterprise number in template {template_id}")
                (enterprise,) = _ENTERPRISE_NUMBER.unpack_from(payload, offset)
                offset += _ENTERPRISE_NUMBER.size
            if field_length == 0:
                raise IpfixMessageError(f"zero-length field in template {template_id} is not supported")
            fields.append(
                TemplateField(ie_id=spec & 0x7FFF, length=field_length, enterprise=enterprise)
            )
        operations.append(
            (
                "define",
                FlowTemplate(
                    template_id=template_id,
                    fields=tuple(fields),
                    is_options=is_options,
                    scope_field_count=scope_field_count,
                ),
            )
        )
    return operations

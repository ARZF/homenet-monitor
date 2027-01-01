"""Pure counter delta tests: no SNMP, no network, no mocks."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.adapters.base import MeasurementScope
from app.core.traffic import (
    CounterDelta,
    DeltaStatus,
    TrafficSample,
    calculate_counter_delta,
    calculate_sample_delta,
    detect_reboot,
)

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
T10 = T0 + timedelta(seconds=10)

C32 = 1 << 32
C64 = 1 << 64


def _sample(
    timestamp: datetime = T0,
    *,
    in_octets: int | None = 1000,
    out_octets: int | None = 2000,
    in_width: int | None = 32,
    out_width: int | None = 32,
    in_name: str | None = "ifInOctets",
    out_name: str | None = "ifOutOctets",
    target_id: str = "interface:1",
) -> TrafficSample:
    return TrafficSample(
        scope=MeasurementScope.INTERFACE,
        target_id=target_id,
        adapter="snmp-if-mib",
        source="IF-MIB",
        timestamp=timestamp,
        in_octets=in_octets,
        out_octets=out_octets,
        in_counter_width=in_width,
        out_counter_width=out_width,
        in_counter_name=in_name,
        out_counter_name=out_name,
    )


# --- calculate_counter_delta: normal and Counter64 -------------------------


def test_normal_increment():
    delta = calculate_counter_delta(1000, 1500, width=32)

    assert delta == CounterDelta(
        status=DeltaStatus.NORMAL,
        bytes=500,
        bytes_per_second=None,
        previous_value=1000,
        current_value=1500,
        width=32,
        detail=None,
    )


def test_unchanged_counter_is_normal_zero_increment():
    delta = calculate_counter_delta(1000, 1000, width=32)

    assert delta.status is DeltaStatus.NORMAL
    assert delta.bytes == 0


def test_counter64_values_above_32bit_range_are_normal():
    previous = 2**33
    delta = calculate_counter_delta(previous, previous + 1000, width=64)

    assert delta.status is DeltaStatus.NORMAL
    assert delta.bytes == 1000
    assert delta.width == 64


def test_value_outside_counter_width_is_ambiguous():
    delta = calculate_counter_delta(1000, C32 + 5, width=32)

    assert delta.status is DeltaStatus.AMBIGUOUS
    assert delta.bytes is None
    assert "32-bit counter" in delta.detail


# --- calculate_counter_delta: wraparound -----------------------------------


def test_counter32_wraparound():
    delta = calculate_counter_delta(C32 - 300, 500, width=32)

    assert delta.status is DeltaStatus.WRAPPED
    assert delta.bytes == 800  # 300 to reach the wrap + 500 after it
    assert "wrapped" in delta.detail


def test_counter32_wraparound_at_exact_zero():
    delta = calculate_counter_delta(C32 - 100, 0, width=32)

    assert delta.status is DeltaStatus.WRAPPED
    assert delta.bytes == 100


def test_counter64_wraparound_is_mathematically_detected():
    delta = calculate_counter_delta(C64 - 5, 10, width=64)

    assert delta.status is DeltaStatus.WRAPPED
    assert delta.bytes == 15


# --- calculate_counter_delta: resets and ambiguity -------------------------


def test_counter32_reset_when_previous_was_not_near_maximum():
    delta = calculate_counter_delta(1_000_000_000, 2_000, width=32)

    assert delta.status is DeltaStatus.RESET
    assert delta.bytes is None
    assert "reset" in delta.detail


def test_counter64_reset():
    delta = calculate_counter_delta(10_000_000_000_000, 500, width=64)

    assert delta.status is DeltaStatus.RESET
    assert delta.bytes is None
    assert delta.width == 64


def test_decrease_mid_range_is_ambiguous_not_wraparound():
    delta = calculate_counter_delta(1_000_000_000, 800_000_000, width=32)

    assert delta.status is DeltaStatus.AMBIGUOUS
    assert delta.bytes is None
    assert "cannot be distinguished" in delta.detail


def test_decrease_near_maximum_with_large_current_value_is_ambiguous():
    delta = calculate_counter_delta(C32 - 100, 2_000_000_000, width=32)

    assert delta.status is DeltaStatus.AMBIGUOUS
    assert delta.bytes is None
    assert "near its maximum" in delta.detail


def test_decrease_well_above_zero_after_near_maximum_is_not_reported_as_wrap():
    # Previous was near the maximum, but the current reading is far above zero: the
    # decrease could be one wrap with lots of traffic or a reset. Do not guess.
    delta = calculate_counter_delta(C32 - 100, C32 // 4, width=32)

    assert delta.status is DeltaStatus.AMBIGUOUS
    assert delta.bytes is None


# --- calculate_counter_delta: explicit flags and incompatibilities ---------


def test_reboot_flag_produces_reset_even_when_counter_increased():
    delta = calculate_counter_delta(100, 500, width=32, reboot_detected=True)

    assert delta.status is DeltaStatus.RESET
    assert delta.bytes is None  # never a misleading delta after a detected reboot
    assert "reboot" in delta.detail


def test_discontinuity_flag_produces_reset():
    delta = calculate_counter_delta(1000, 1500, width=32, discontinuity_detected=True)

    assert delta.status is DeltaStatus.RESET
    assert delta.bytes is None
    assert "discontinuity" in delta.detail


def test_reboot_takes_precedence_over_incompatible_source():
    delta = calculate_counter_delta(
        1000, 1500, width=64, previous_width=32, source_changed=True, reboot_detected=True
    )

    assert delta.status is DeltaStatus.RESET
    assert delta.bytes is None


def test_width_change_is_ambiguous():
    delta = calculate_counter_delta(1000, 2000, width=64, previous_width=32)

    assert delta.status is DeltaStatus.AMBIGUOUS
    assert delta.bytes is None
    assert "width changed from 32 to 64" in delta.detail


def test_source_change_is_ambiguous():
    delta = calculate_counter_delta(1000, 2000, width=32, source_changed=True)

    assert delta.status is DeltaStatus.AMBIGUOUS
    assert delta.bytes is None
    assert "source changed" in delta.detail


# --- calculate_counter_delta: missing data ---------------------------------


def test_missing_previous_reading():
    delta = calculate_counter_delta(None, 100, width=32)

    assert delta.status is DeltaStatus.INSUFFICIENT_DATA
    assert delta.bytes is None
    assert delta.detail == "missing previous reading"


def test_missing_current_reading():
    delta = calculate_counter_delta(100, None, width=32)

    assert delta.status is DeltaStatus.INSUFFICIENT_DATA
    assert delta.bytes is None
    assert delta.detail == "missing current reading"


def test_both_readings_missing():
    delta = calculate_counter_delta(None, None, width=32)

    assert delta.status is DeltaStatus.INSUFFICIENT_DATA
    assert delta.bytes is None


# --- detect_reboot ---------------------------------------------------------


@pytest.mark.parametrize(
    ("previous", "current", "expected"),
    [
        (1000, 900, True),
        (900, 1000, False),
        (1000, 1000, False),
        (None, 100, False),
        (100, None, False),
        (None, None, False),
    ],
)
def test_detect_reboot(previous, current, expected):
    assert detect_reboot(previous, current) is expected


# --- calculate_sample_delta ------------------------------------------------


def test_sample_delta_normal_with_rates():
    previous = _sample(T0, in_octets=1000, out_octets=2000)
    current = _sample(T10, in_octets=3000, out_octets=2500)

    delta = calculate_sample_delta(previous, current)

    assert delta.target_id == "interface:1"
    assert delta.scope is MeasurementScope.INTERFACE
    assert delta.previous_timestamp == T0
    assert delta.current_timestamp == T10
    assert delta.elapsed_seconds == 10.0
    assert delta.reboot_detected is False
    assert delta.in_delta == CounterDelta(
        status=DeltaStatus.NORMAL,
        bytes=2000,
        bytes_per_second=200.0,
        previous_value=1000,
        current_value=3000,
        width=32,
    )
    assert delta.out_delta.status is DeltaStatus.NORMAL
    assert delta.out_delta.bytes == 500
    assert delta.out_delta.bytes_per_second == 50.0


def test_sample_delta_counter32_wraparound_with_rate():
    previous = _sample(T0, in_octets=C32 - 500, out_octets=10)
    current = _sample(T10, in_octets=500, out_octets=20)

    delta = calculate_sample_delta(previous, current)

    assert delta.in_delta.status is DeltaStatus.WRAPPED
    assert delta.in_delta.bytes == 1000
    assert delta.in_delta.bytes_per_second == 100.0
    assert delta.out_delta.status is DeltaStatus.NORMAL
    assert delta.out_delta.bytes == 10


def test_sample_delta_reset_produces_no_delta_and_no_rate():
    previous = _sample(T0, in_octets=1_000_000, out_octets=2_000_000)
    current = _sample(T10, in_octets=100, out_octets=200)

    delta = calculate_sample_delta(previous, current)

    for direction in (delta.in_delta, delta.out_delta):
        assert direction.status is DeltaStatus.RESET
        assert direction.bytes is None
        assert direction.bytes_per_second is None


def test_sample_delta_zero_elapsed_has_no_rate():
    previous = _sample(T0, in_octets=1000, out_octets=2000)
    current = _sample(T0, in_octets=3000, out_octets=2500)

    delta = calculate_sample_delta(previous, current)

    assert delta.elapsed_seconds is None
    assert delta.in_delta.status is DeltaStatus.NORMAL
    assert delta.in_delta.bytes == 2000
    assert delta.in_delta.bytes_per_second is None
    assert delta.out_delta.bytes_per_second is None


def test_sample_delta_negative_elapsed_has_no_rate():
    previous = _sample(T10, in_octets=1000, out_octets=2000)
    current = _sample(T0, in_octets=3000, out_octets=2500)

    delta = calculate_sample_delta(previous, current)

    assert delta.elapsed_seconds is None
    assert delta.in_delta.bytes == 2000
    assert delta.in_delta.bytes_per_second is None


def test_sample_delta_mixed_naive_and_aware_timestamps_has_no_rate():
    previous = _sample(T0.replace(tzinfo=None), in_octets=1000, out_octets=2000)
    current = _sample(T10, in_octets=3000, out_octets=2500)

    delta = calculate_sample_delta(previous, current)

    assert delta.elapsed_seconds is None
    assert delta.in_delta.bytes == 2000
    assert delta.in_delta.bytes_per_second is None


def test_sample_delta_without_previous_sample_is_insufficient():
    current = _sample(T10, in_octets=3000, out_octets=2500)

    delta = calculate_sample_delta(None, current)

    assert delta.previous_timestamp is None
    assert delta.current_timestamp == T10
    assert delta.elapsed_seconds is None
    for direction in (delta.in_delta, delta.out_delta):
        assert direction.status is DeltaStatus.INSUFFICIENT_DATA
        assert direction.bytes is None
        assert direction.bytes_per_second is None
    assert delta.in_delta.detail == "missing previous reading"


def test_sample_delta_missing_one_direction_only():
    previous = _sample(T0, in_octets=None, out_octets=2000)
    current = _sample(T10, in_octets=3000, out_octets=2500)

    delta = calculate_sample_delta(previous, current)

    assert delta.in_delta.status is DeltaStatus.INSUFFICIENT_DATA
    assert delta.in_delta.bytes is None
    assert delta.out_delta.status is DeltaStatus.NORMAL
    assert delta.out_delta.bytes == 500
    assert delta.out_delta.bytes_per_second == 50.0


def test_sample_delta_reboot_flag_resets_both_directions_even_if_values_grew():
    previous = _sample(T0, in_octets=1000, out_octets=2000)
    current = _sample(T10, in_octets=50_000, out_octets=90_000)

    delta = calculate_sample_delta(previous, current, reboot_detected=True)

    assert delta.reboot_detected is True
    for direction in (delta.in_delta, delta.out_delta):
        assert direction.status is DeltaStatus.RESET
        assert direction.bytes is None
        assert direction.bytes_per_second is None
        assert "reboot" in direction.detail


def test_sample_delta_discontinuity_flag_resets_both_directions():
    previous = _sample(T0, in_octets=1000, out_octets=2000)
    current = _sample(T10, in_octets=3000, out_octets=2500)

    delta = calculate_sample_delta(previous, current, discontinuity_detected=True)

    assert delta.discontinuity_detected is True
    for direction in (delta.in_delta, delta.out_delta):
        assert direction.status is DeltaStatus.RESET
        assert direction.bytes is None
        assert "discontinuity" in direction.detail


def test_sample_delta_source_change_is_ambiguous():
    previous = _sample(T0, in_octets=1000, out_octets=2000, in_width=32, in_name="ifInOctets")
    current = _sample(
        T10, in_octets=3000, out_octets=2500, in_width=64, in_name="ifHCInOctets"
    )

    delta = calculate_sample_delta(previous, current)

    assert delta.in_delta.status is DeltaStatus.AMBIGUOUS
    assert delta.in_delta.bytes is None
    assert delta.in_delta.bytes_per_second is None
    assert "source changed" in delta.in_delta.detail
    assert delta.out_delta.status is DeltaStatus.NORMAL
    assert delta.out_delta.bytes == 500


def test_sample_delta_width_change_with_same_name_is_ambiguous():
    previous = _sample(T0, in_octets=1000, out_octets=2000, in_width=32, in_name="ifInOctets")
    current = _sample(T10, in_octets=3000, out_octets=2500, in_width=64, in_name="ifInOctets")

    delta = calculate_sample_delta(previous, current)

    assert delta.in_delta.status is DeltaStatus.AMBIGUOUS
    assert delta.in_delta.bytes is None
    assert "width changed from 32 to 64" in delta.in_delta.detail
    assert delta.out_delta.status is DeltaStatus.NORMAL


def test_sample_delta_rejects_samples_from_different_targets_or_scopes():
    previous = _sample(T0, target_id="interface:1")
    other_target = _sample(T10, target_id="interface:2")

    with pytest.raises(ValueError, match="same target and measurement scope"):
        calculate_sample_delta(previous, other_target)

    # Same target_id but interface scope on one side: still refused.
    previous_device = previous.model_copy(update={"scope": MeasurementScope.ESTIMATED})
    with pytest.raises(ValueError, match="same target and measurement scope"):
        calculate_sample_delta(previous_device, _sample(T10))


def test_sample_delta_counter_reset_is_not_reported_as_negative_traffic():
    previous = _sample(T0, in_octets=500_000_000, out_octets=600_000_000)
    current = _sample(T10, in_octets=5_000, out_octets=7_000)

    delta = calculate_sample_delta(previous, current)

    assert delta.in_delta.status is DeltaStatus.RESET
    assert delta.out_delta.status is DeltaStatus.RESET
    assert delta.in_delta.bytes is None
    assert delta.out_delta.bytes is None

"""Vendor-neutral traffic samples and counter delta math.

Counter values are cumulative octet counts read from an adapter; nothing here knows
about SNMP or any router model. Interface counters describe all traffic crossing an
interface and are never converted into per-device usage.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field

from app.adapters.base import MeasurementScope

CounterWidth = Literal[32, 64]

# A decreased counter reading is judged by where both readings sit in the counter range:
# within 1/16 of the range from the maximum counts as "near max", within 1/16 from zero
# as "near zero" (~268 MB for a 32-bit counter). Outside those windows a wraparound and a
# reset cannot be told apart, so the result is reported as ambiguous instead of guessed.
_WRAP_WINDOW_DIVISOR = 16


class Reliability(str, Enum):
    MEASURED = "measured"  # read directly from a counter
    ESTIMATED = "estimated"  # derived or estimated value; never used for IF-MIB counters


class DeltaStatus(str, Enum):
    NORMAL = "normal"
    WRAPPED = "wrapped"
    RESET = "reset"
    INSUFFICIENT_DATA = "insufficient_data"
    AMBIGUOUS = "ambiguous"


class TrafficSample(BaseModel):
    """Cumulative octet counters for one measured target at one instant.

    ``scope`` states what the counters describe: an ``interface`` sample covers every
    device behind that interface, never a single device. ``in_octets``/``out_octets`` are
    relative to the interface (received by / transmitted by it).
    """

    scope: MeasurementScope
    target_id: str
    adapter: str
    source: str
    timestamp: datetime
    in_octets: int | None = None
    out_octets: int | None = None
    in_counter_width: CounterWidth | None = None
    out_counter_width: CounterWidth | None = None
    in_counter_name: str | None = None
    out_counter_name: str | None = None
    reliability: Reliability = Reliability.MEASURED


class CounterDelta(BaseModel):
    """Difference between two consecutive readings of one cumulative counter."""

    status: DeltaStatus
    bytes: int | None = Field(
        default=None, description="Octets counted between the readings; only set for normal/wrapped"
    )
    bytes_per_second: float | None = Field(
        default=None, description="Only set by calculate_sample_delta when elapsed time is positive"
    )
    previous_value: int | None = None
    current_value: int | None = None
    width: CounterWidth | None = None
    detail: str | None = None


class TrafficDelta(BaseModel):
    """Delta for both directions between two consecutive samples of the same target."""

    target_id: str
    scope: MeasurementScope
    previous_timestamp: datetime | None = None
    current_timestamp: datetime
    elapsed_seconds: float | None = Field(
        default=None, description="Positive elapsed time; None when timestamps are missing or not increasing"
    )
    reboot_detected: bool = False
    discontinuity_detected: bool = False
    in_delta: CounterDelta
    out_delta: CounterDelta


def detect_reboot(previous_uptime_ticks: int | None, current_uptime_ticks: int | None) -> bool:
    """True when sysUpTime went backwards between two readings, which indicates a reboot.

    TimeTicks wraps every ~497 days; with only two readings that wrap is indistinguishable
    from a reboot and is treated the same way (counters are not compared across it).
    """
    if previous_uptime_ticks is None or current_uptime_ticks is None:
        return False
    return current_uptime_ticks < previous_uptime_ticks


def calculate_counter_delta(
    previous: int | None,
    current: int | None,
    *,
    width: CounterWidth = 32,
    previous_width: CounterWidth | None = None,
    source_changed: bool = False,
    reboot_detected: bool = False,
    discontinuity_detected: bool = False,
) -> CounterDelta:
    """Difference between two readings of one counter, or why it cannot be trusted.

    ``bytes`` is only set for ``normal`` and ``wrapped``. After a detected reset (flag or
    likely numeric reset) or when the situation is ambiguous no delta is produced.
    """
    context = {"previous_value": previous, "current_value": current, "width": width}

    if previous is None or current is None:
        missing = "previous" if previous is None else "current"
        return CounterDelta(
            status=DeltaStatus.INSUFFICIENT_DATA, detail=f"missing {missing} reading", **context
        )
    if reboot_detected:
        return CounterDelta(
            status=DeltaStatus.RESET, detail="device reboot detected between readings", **context
        )
    if discontinuity_detected:
        return CounterDelta(
            status=DeltaStatus.RESET,
            detail="counter discontinuity detected between readings",
            **context,
        )
    if source_changed:
        return CounterDelta(
            status=DeltaStatus.AMBIGUOUS,
            detail="counter source changed between readings; values are not comparable",
            **context,
        )
    if previous_width is not None and previous_width != width:
        return CounterDelta(
            status=DeltaStatus.AMBIGUOUS,
            detail=f"counter width changed from {previous_width} to {width} bits between readings",
            **context,
        )

    modulus = 1 << width
    if not (0 <= previous < modulus) or not (0 <= current < modulus):
        return CounterDelta(
            status=DeltaStatus.AMBIGUOUS,
            detail=f"value outside the range of a {width}-bit counter",
            **context,
        )

    if current >= previous:
        return CounterDelta(status=DeltaStatus.NORMAL, bytes=current - previous, **context)

    # The counter decreased. A wraparound needs the previous reading near the maximum;
    # a reset shows up as the current reading back near zero.
    window = modulus // _WRAP_WINDOW_DIVISOR
    previous_near_max = previous >= modulus - window
    current_near_zero = current <= window

    if previous_near_max and current_near_zero:
        return CounterDelta(
            status=DeltaStatus.WRAPPED,
            bytes=(modulus - previous) + current,
            detail=f"{width}-bit counter wrapped once between readings",
            **context,
        )
    if previous_near_max:
        return CounterDelta(
            status=DeltaStatus.AMBIGUOUS,
            detail=(
                "counter decreased while near its maximum; could be a wraparound with more "
                "traffic than one wrap window or a reset"
            ),
            **context,
        )
    if current_near_zero:
        return CounterDelta(
            status=DeltaStatus.RESET,
            detail="counter is back near zero without having been near its maximum; treated as a reset",
            **context,
        )
    return CounterDelta(
        status=DeltaStatus.AMBIGUOUS,
        detail="counter decreased; a wraparound and a reset cannot be distinguished reliably",
        **context,
    )


def calculate_sample_delta(
    previous: TrafficSample | None,
    current: TrafficSample,
    *,
    reboot_detected: bool = False,
    discontinuity_detected: bool = False,
) -> TrafficDelta:
    """Delta for both directions between two samples of the same target.

    Rates are computed only when the elapsed time between the timestamps is known and
    positive. ``reboot_detected`` can be derived with ``detect_reboot()`` from sysUpTime
    readings of the two collections.
    """
    if previous is not None and (
        previous.target_id != current.target_id or previous.scope is not current.scope
    ):
        raise ValueError("samples must describe the same target and measurement scope")

    elapsed = _elapsed_seconds(previous.timestamp, current.timestamp) if previous is not None else None

    if previous is None:
        in_delta = calculate_counter_delta(None, current.in_octets, width=current.in_counter_width or 32)
        out_delta = calculate_counter_delta(
            None, current.out_octets, width=current.out_counter_width or 32
        )
    else:
        in_delta = calculate_counter_delta(
            previous.in_octets,
            current.in_octets,
            width=current.in_counter_width or 32,
            previous_width=previous.in_counter_width,
            source_changed=previous.in_counter_name != current.in_counter_name,
            reboot_detected=reboot_detected,
            discontinuity_detected=discontinuity_detected,
        )
        out_delta = calculate_counter_delta(
            previous.out_octets,
            current.out_octets,
            width=current.out_counter_width or 32,
            previous_width=previous.out_counter_width,
            source_changed=previous.out_counter_name != current.out_counter_name,
            reboot_detected=reboot_detected,
            discontinuity_detected=discontinuity_detected,
        )

    return TrafficDelta(
        target_id=current.target_id,
        scope=current.scope,
        previous_timestamp=previous.timestamp if previous is not None else None,
        current_timestamp=current.timestamp,
        elapsed_seconds=elapsed,
        reboot_detected=reboot_detected,
        discontinuity_detected=discontinuity_detected,
        in_delta=_with_rate(in_delta, elapsed),
        out_delta=_with_rate(out_delta, elapsed),
    )


def _elapsed_seconds(previous: datetime, current: datetime) -> float | None:
    try:
        elapsed = (current - previous).total_seconds()
    except TypeError:  # mixing naive and aware timestamps: no reliable elapsed time
        return None
    return elapsed if elapsed > 0 else None


def _with_rate(delta: CounterDelta, elapsed: float | None) -> CounterDelta:
    if delta.bytes is None or elapsed is None:
        return delta
    return delta.model_copy(update={"bytes_per_second": delta.bytes / elapsed})

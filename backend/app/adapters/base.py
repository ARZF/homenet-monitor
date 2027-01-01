"""Vendor-independent adapter contracts: measurement scope and capability reporting."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict


class MeasurementScope(str, Enum):
    """What a traffic measurement actually describes. Never upgrade a scope when presenting it."""

    DEVICE = "device"  # traffic attributable to one device (e.g. per-client counters)
    INTERFACE = "interface"  # all traffic crossing one network interface; aggregate, not per-device
    ESTIMATED = "estimated"  # derived estimate, not a direct measurement


class AdapterCapabilities(BaseModel):
    """What an adapter can measure. Anything not reported is False, never optimistic.

    Adapters may add their own flags (``extra="allow"``); future adapters should subclass
    this model to declare and document those flags.
    """

    model_config = ConfigDict(extra="allow")

    interface_traffic: bool = False
    per_device_traffic: bool = False

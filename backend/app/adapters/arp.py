"""Host ARP/neighbour cache discovery.

Reads only local OS state: no packets are sent and no host is probed. Platform-specific
parsing lives in one pure parser per platform; the dispatcher only chooses the source.

An ARP cache entry is a cached binding, not proof that a device is currently online or
reachable, so observations from this source never mark a device as online.
"""

from __future__ import annotations

import locale
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from app.core.devices import (
    Confidence,
    DeviceObservation,
    DeviceSource,
    normalize_ipv4,
    normalize_mac,
)

_ARP_CONFIDENCE = Confidence.HIGH

# Linux /proc/net/arp flags (include/uapi/linux/if_arp.h).
_ATF_COM = 0x2  # complete entry: the MAC field is valid
_ATF_PERM = 0x4  # permanent (static) entry

# BSD/macOS: "? (192.168.1.10) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]"
_MACOS_ARP_LINE = re.compile(
    r"\((?P<ip>[^)]+)\)\s+at\s+(?P<mac>[0-9a-fA-F:]+)\s+on\s+(?P<interface>\S+)"
)


class ArpDiscoveryError(RuntimeError):
    """Raised when the host ARP/neighbour cache cannot be read."""


@dataclass(frozen=True)
class ArpEntry:
    """One validated row from a host ARP cache."""

    ip_address: str
    mac_address: str
    entry_type: str | None = None
    state: str | None = None


@dataclass(frozen=True)
class ArpCacheResult:
    observations: list[DeviceObservation]
    method: str  # windows_arp | proc_net_arp | ip_neigh | macos_arp


# --- pure parsers (one per platform format) --------------------------------


def parse_windows_arp(text: str) -> list[ArpEntry]:
    """Parse `arp -a` output. Accepts only 3-token rows with a usable IPv4 and unicast MAC.

    Windows prints one table per interface, e.g.:
        Interface: 192.168.1.20 --- 0x7
          Internet Address      Physical Address      Type
          192.168.1.1           c8-3a-35-12-34-56     dynamic
          192.168.1.255         ff-ff-ff-ff-ff-ff     static
    """
    entries: list[ArpEntry] = []
    for line in text.splitlines():
        tokens = line.split()
        if len(tokens) != 3:
            continue
        ip_address = normalize_ipv4(tokens[0])
        mac_address = normalize_mac(tokens[1])
        if ip_address is None or mac_address is None:
            continue
        entries.append(
            ArpEntry(ip_address, mac_address, entry_type=tokens[2].lower() or None)
        )
    return entries


def parse_proc_net_arp(text: str) -> list[ArpEntry]:
    """Parse Linux /proc/net/arp. Incomplete entries (ATF_COM unset) are skipped.

        IP address       HW type     Flags       HW address            Mask     Device
        192.168.1.10     0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
        192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        eth0
    """
    entries: list[ArpEntry] = []
    for line in text.splitlines()[1:]:  # first line is the header
        tokens = line.split()
        if len(tokens) < 6:
            continue
        ip_address = normalize_ipv4(tokens[0])
        mac_address = normalize_mac(tokens[3])
        if ip_address is None or mac_address is None:
            continue
        try:
            flags = int(tokens[2], 16)
        except ValueError:
            continue
        if not flags & _ATF_COM:
            continue  # incomplete entry: the MAC column is only a placeholder
        entries.append(
            ArpEntry(
                ip_address,
                mac_address,
                entry_type="static" if flags & _ATF_PERM else "dynamic",
            )
        )
    return entries


def parse_ip_neigh(text: str) -> list[ArpEntry]:
    """Parse `ip neigh show`. Rows without `lladdr` (FAILED/INCOMPLETE) and IPv6 rows are skipped."""
    entries: list[ArpEntry] = []
    for line in text.splitlines():
        tokens = line.split()
        if len(tokens) < 4 or "lladdr" not in tokens:
            continue
        ip_address = normalize_ipv4(tokens[0])
        if ip_address is None:
            continue
        position = tokens.index("lladdr")
        if position + 1 >= len(tokens):
            continue
        mac_address = normalize_mac(tokens[position + 1])
        if mac_address is None:
            continue
        # Flags such as "router" can follow the lladdr; the neighbour state is last.
        last = tokens[-1]
        state = last.lower() if last != tokens[position + 1] else None
        entry_type = "static" if state == "permanent" else "dynamic"
        entries.append(ArpEntry(ip_address, mac_address, entry_type=entry_type, state=state))
    return entries


def parse_macos_arp(text: str) -> list[ArpEntry]:
    """Parse `arp -an` output. Entries shown as `(incomplete)` are skipped.

        ? (192.168.1.1) at 0:1c:b3:aa:bb:cc on en0 ifscope [ethernet]
        ? (192.168.1.50) at (incomplete) on en0 ifscope [ethernet]
    """
    entries: list[ArpEntry] = []
    for line in text.splitlines():
        match = _MACOS_ARP_LINE.search(line)
        if match is None:
            continue
        ip_address = normalize_ipv4(match.group("ip"))
        mac_address = normalize_mac(match.group("mac"))
        if ip_address is None or mac_address is None:
            continue
        entry_type = "static" if "permanent" in line.lower() else "dynamic"
        entries.append(ArpEntry(ip_address, mac_address, entry_type=entry_type))
    return entries


# --- platform dispatch and I/O ---------------------------------------------


def _run_command(args: Sequence[str], timeout: float) -> str:
    try:
        completed = subprocess.run(list(args), capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ArpDiscoveryError(f"failed to run {' '.join(args)}: {exc}") from exc
    if completed.returncode != 0:
        stderr = completed.stderr.decode(locale.getpreferredencoding(False), "replace")
        raise ArpDiscoveryError(
            f"{' '.join(args)} exited with {completed.returncode}: {stderr.strip()}"
        )
    # Windows console output uses the active code page, which is often not UTF-8.
    return completed.stdout.decode(locale.getpreferredencoding(False), "replace")


def _to_observations(entries: Sequence[ArpEntry], timestamp: datetime) -> list[DeviceObservation]:
    return [
        DeviceObservation(
            source=DeviceSource.ARP_CACHE,
            ip_address=entry.ip_address,
            mac_address=entry.mac_address,
            confidence=_ARP_CONFIDENCE,
            observed_at=timestamp,
            entry_type=entry.entry_type,
            state=entry.state,
        )
        for entry in entries
    ]


def discover_arp_cache(*, timestamp: datetime, timeout: float = 5.0) -> ArpCacheResult:
    """Read this host's ARP/neighbour cache. Raises ArpDiscoveryError when it cannot be read."""
    if sys.platform.startswith("win"):
        text = _run_command(["arp", "-a"], timeout)
        return ArpCacheResult(_to_observations(parse_windows_arp(text), timestamp), "windows_arp")

    if sys.platform == "linux":
        try:
            text = Path("/proc/net/arp").read_text(encoding="ascii", errors="replace")
        except OSError:
            # /proc unavailable (e.g. restricted container): fall back to `ip neigh`.
            text = _run_command(["ip", "neigh", "show"], timeout)
            return ArpCacheResult(_to_observations(parse_ip_neigh(text), timestamp), "ip_neigh")
        return ArpCacheResult(
            _to_observations(parse_proc_net_arp(text), timestamp), "proc_net_arp"
        )

    if sys.platform == "darwin":
        text = _run_command(["arp", "-an"], timeout)
        return ArpCacheResult(_to_observations(parse_macos_arp(text), timestamp), "macos_arp")

    raise ArpDiscoveryError(f"unsupported platform for ARP cache discovery: {sys.platform}")

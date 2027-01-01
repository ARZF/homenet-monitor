"""Default gateway detection.

The collector needs the router's IPv4 address before it can talk SNMP. Detection
is deliberately kept separate from SNMP so it can be tested and reused.

Design notes:
- Platform I/O is thin; all parsing lives in pure functions that take raw text,
  so unit tests never need a real network or subprocess.
- Hosts often have several default routes (VPN tunnels, virtual adapters). We
  prefer the lowest-metric route that has a real next-hop gateway, because
  "on-link" defaults (point-to-point VPNs) carry no router address.
"""

from __future__ import annotations

import ipaddress
import locale
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

# Gateway tokens that mean "no next hop; deliver directly on the local link".
_ON_LINK_TOKENS = frozenset({"on-link", "onlink", "*", "0.0.0.0"})

# Metric used when a route does not report one, so it sorts last.
_UNKNOWN_METRIC = 1 << 30


class GatewayDetectionError(RuntimeError):
    """Raised when the default gateway cannot be determined."""


@dataclass(frozen=True)
class GatewayCandidate:
    """A single default route candidate."""

    gateway: str | None
    interface: str | None
    metric: int | None
    is_on_link: bool = False


@dataclass(frozen=True)
class GatewayInfo:
    """The selected default gateway plus everything we saw while looking."""

    gateway: str
    interface: str | None
    metric: int | None
    source: str
    candidates: tuple[GatewayCandidate, ...]


def _normalize_gateway(token: str) -> str | None:
    """Return a canonical IPv4 gateway string, or None if not a usable address."""
    if token.lower() in _ON_LINK_TOKENS:
        return None
    try:
        return str(ipaddress.IPv4Address(token))
    except ValueError:
        return None


def select_gateway(candidates: Sequence[GatewayCandidate]) -> GatewayCandidate | None:
    """Pick the best default route: lowest metric with a real next-hop gateway."""
    routable = [c for c in candidates if not c.is_on_link and c.gateway]
    if not routable:
        return None
    return min(routable, key=lambda c: c.metric if c.metric is not None else _UNKNOWN_METRIC)


def parse_windows_route_print(text: str) -> list[GatewayCandidate]:
    """Parse `route print -4` output, restricted to the Active Routes table.

    Rows look like:
        0.0.0.0   0.0.0.0   10.197.106.52   10.197.106.180   25
        0.0.0.0   0.0.0.0        On-link    10.173.251.187    1
    """
    candidates: list[GatewayCandidate] = []
    in_active_routes = False

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith("active routes"):
            in_active_routes = True
            continue
        if stripped.lower().startswith("persistent routes"):
            break
        if not in_active_routes:
            continue

        tokens = stripped.split()
        # dest, netmask, gateway, interface, metric
        if len(tokens) < 5 or tokens[0] != "0.0.0.0" or tokens[1] != "0.0.0.0":
            continue
        try:
            metric: int | None = int(tokens[4])
        except ValueError:
            continue  # header or persistent-route row

        gateway = _normalize_gateway(tokens[2])
        candidates.append(
            GatewayCandidate(
                gateway=gateway,
                interface=tokens[3],
                metric=metric,
                is_on_link=gateway is None,
            )
        )

    return candidates


def parse_proc_net_route(text: str) -> list[GatewayCandidate]:
    """Parse Linux /proc/net/route. Addresses are hex-encoded little-endian."""

    def _decode(hex_value: str) -> str:
        return str(ipaddress.IPv4Address(int(hex_value, 16).to_bytes(4, "little")))

    candidates: list[GatewayCandidate] = []
    lines = text.splitlines()
    for line in lines[1:]:  # first line is the column header
        tokens = line.split()
        if len(tokens) < 8:
            continue
        iface, destination, gateway_hex, _flags, _refcnt, _use, metric_tok, mask = tokens[:8]
        if destination != "00000000" or mask != "00000000":
            continue
        try:
            metric: int | None = int(metric_tok)
            gateway = _decode(gateway_hex)
        except ValueError:
            continue
        is_on_link = gateway == "0.0.0.0"
        candidates.append(
            GatewayCandidate(
                gateway=None if is_on_link else gateway,
                interface=iface,
                metric=metric,
                is_on_link=is_on_link,
            )
        )

    return candidates


def parse_netstat_default(text: str) -> list[GatewayCandidate]:
    """Parse BSD/macOS `netstat -rn -f inet`, e.g.:
    default            192.168.1.1        UGScg          en0
    """
    candidates: list[GatewayCandidate] = []
    for line in text.splitlines():
        tokens = line.split()
        if len(tokens) < 4 or tokens[0].lower() != "default":
            continue
        gateway = _normalize_gateway(tokens[1])
        candidates.append(
            GatewayCandidate(
                gateway=gateway,
                interface=tokens[3],
                metric=None,
                is_on_link=gateway is None,
            )
        )
    return candidates


def _run_command(args: Sequence[str], timeout: float) -> str:
    try:
        completed = subprocess.run(
            list(args),
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GatewayDetectionError(f"failed to run {' '.join(args)}: {exc}") from exc

    if completed.returncode != 0:
        stderr = completed.stderr.decode(locale.getpreferredencoding(False), "replace")
        raise GatewayDetectionError(
            f"{' '.join(args)} exited with {completed.returncode}: {stderr.strip()}"
        )

    # Windows encodes console output in the active code page, which is often not
    # UTF-8; decode defensively rather than letting a decode error abort detection.
    return completed.stdout.decode(locale.getpreferredencoding(False), "replace")


def _collect_candidates(timeout: float) -> tuple[list[GatewayCandidate], str]:
    if sys.platform.startswith("win"):
        return parse_windows_route_print(_run_command(["route", "print", "-4"], timeout)), (
            "windows-route-print"
        )

    if sys.platform == "linux":
        try:
            text = Path("/proc/net/route").read_text(encoding="ascii")
        except OSError as exc:
            raise GatewayDetectionError(f"cannot read /proc/net/route: {exc}") from exc
        return parse_proc_net_route(text), "proc-net-route"

    if sys.platform == "darwin" or sys.platform.startswith(("freebsd", "openbsd", "netbsd")):
        return parse_netstat_default(
            _run_command(["netstat", "-rn", "-f", "inet"], timeout)
        ), "netstat-route-table"

    raise GatewayDetectionError(f"unsupported platform for gateway detection: {sys.platform}")


def detect_default_gateway(*, timeout: float = 5.0) -> GatewayInfo:
    """Detect the local IPv4 default gateway."""
    candidates, source = _collect_candidates(timeout)
    selected = select_gateway(candidates)
    if selected is None:
        if candidates:
            raise GatewayDetectionError(
                "only on-link default routes found; no router address is configured "
                f"(candidates: {candidates})"
            )
        raise GatewayDetectionError("no IPv4 default route found")

    assert selected.gateway is not None  # guaranteed by select_gateway
    return GatewayInfo(
        gateway=selected.gateway,
        interface=selected.interface,
        metric=selected.metric,
        source=source,
        candidates=tuple(candidates),
    )

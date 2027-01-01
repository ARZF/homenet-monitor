"""Tests for default gateway detection (no real network required)."""

from __future__ import annotations

import subprocess
import sys

import pytest

from app.core import gateway as gateway_mod
from app.core.gateway import (
    GatewayCandidate,
    GatewayDetectionError,
    detect_default_gateway,
    parse_netstat_default,
    parse_proc_net_route,
    parse_windows_route_print,
    select_gateway,
)

# A real `route print -4` excerpt containing:
#  - an on-link default from a point-to-point VPN adapter (no next hop)
#  - a real default route via the router
#  - a /32 host route and a LAN route that must be ignored
WINDOWS_ROUTE_PRINT = """
===========================================================================
Interface List
 45...........................Windscribe IKEv2
 14...........................Wintun Userspace Tunnel
 19...dc 41 a9 27 35 ee ......Intel(R) Wireless-AC 9560
  1...........................Software Loopback Interface 1
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0    10.197.106.52   10.197.106.180     25
          0.0.0.0          0.0.0.0         On-link    10.173.251.187      1
     2.189.68.126  255.255.255.255    10.197.106.52   10.197.106.180     50
       10.197.106.0    255.255.255.0         On-link    10.197.106.180    281
===========================================================================
Persistent Routes:
  None
"""


# --- Windows `route print -4` parsing ------------------------------------


def test_parse_windows_route_print_finds_both_default_routes():
    candidates = parse_windows_route_print(WINDOWS_ROUTE_PRINT)

    assert len(candidates) == 2
    assert candidates[0] == GatewayCandidate(
        gateway="10.197.106.52", interface="10.197.106.180", metric=25
    )
    assert candidates[1].is_on_link is True
    assert candidates[1].gateway is None
    assert candidates[1].metric == 1


def test_parse_windows_route_print_ignores_non_default_and_persistent_routes():
    text = WINDOWS_ROUTE_PRINT + """
  192.168.99.0    255.255.255.0     192.168.1.1      192.168.99.5    100
           0.0.0.0          0.0.0.0     192.168.250.1      10.0.0.1    999
"""
    candidates = parse_windows_route_print(text)

    # The persistent route appears after the "Persistent Routes:" marker and must
    # not be treated as an active default route.
    assert [c.gateway for c in candidates] == ["10.197.106.52", None]


def test_parse_windows_route_print_handles_empty_output():
    assert parse_windows_route_print("") == []
    assert parse_windows_route_print("garbage without a table header\n") == []


def test_parse_windows_route_print_skips_unparseable_metric_rows():
    text = "Active Routes:\n  0.0.0.0  0.0.0.0  192.168.1.1  192.168.1.20  <bad>\n"
    assert parse_windows_route_print(text) == []


# --- Candidate selection --------------------------------------------------


def test_select_gateway_prefers_lowest_metric():
    candidates = [
        GatewayCandidate(gateway="192.168.1.1", interface="eth0", metric=None),
        GatewayCandidate(gateway="10.0.0.1", interface="eth1", metric=25),
        GatewayCandidate(gateway="172.16.0.1", interface="eth2", metric=5),
    ]
    assert select_gateway(candidates).gateway == "172.16.0.1"


def test_select_gateway_ignores_on_link_defaults_even_when_metric_is_lower():
    candidates = [
        GatewayCandidate(gateway=None, interface="wintun", metric=1, is_on_link=True),
        GatewayCandidate(gateway="10.197.106.52", interface="eth0", metric=25),
    ]
    assert select_gateway(candidates).gateway == "10.197.106.52"


def test_select_gateway_returns_none_when_only_on_link_routes_exist():
    candidates = [GatewayCandidate(gateway=None, interface="wintun", metric=1, is_on_link=True)]
    assert select_gateway(candidates) is None


def test_select_gateway_sorts_missing_metric_last():
    candidates = [
        GatewayCandidate(gateway="192.168.1.1", interface="eth0", metric=None),
        GatewayCandidate(gateway="10.0.0.1", interface="eth1", metric=100),
    ]
    assert select_gateway(candidates).gateway == "10.0.0.1"


def test_select_gateway_returns_none_for_empty_input():
    assert select_gateway([]) is None


# --- Linux /proc/net/route ------------------------------------------------


PROC_NET_ROUTE = """Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
wlan0\t00000000\t0100000A\t0003\t0\t0\t600\t00000000\t0\t0\t0
"""


def test_parse_proc_net_route_decodes_little_endian_gateway():
    candidates = parse_proc_net_route(PROC_NET_ROUTE)

    assert [(c.gateway, c.interface, c.metric) for c in candidates] == [
        ("192.168.1.1", "eth0", 0),
        ("10.0.0.1", "wlan0", 600),
    ]


def test_parse_proc_net_route_marks_zero_gateway_as_on_link():
    text = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" \
           "tun0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\n"
    candidates = parse_proc_net_route(text)

    assert candidates[0].is_on_link is True
    assert candidates[0].gateway is None


# --- BSD / macOS netstat --------------------------------------------------


NETSTAT_DARWIN = """Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
default            link#14            UCSIg               utun3
127                127.0.0.1          UCS                   lo0
192.168.1          link#6             UCS                   en0
"""


def test_parse_netstat_default_extracts_gateway_and_interface():
    candidates = parse_netstat_default(NETSTAT_DARWIN)

    assert len(candidates) == 2
    assert candidates[0].gateway == "192.168.1.1"
    assert candidates[0].interface == "en0"
    # `link#14` is not an IP address, so it is not a usable router address.
    assert candidates[1].gateway is None
    assert candidates[1].is_on_link is True


# --- detect_default_gateway: platform dispatch + error handling -----------


def test_detect_default_gateway_windows(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(gateway_mod, "_run_command", lambda args, timeout: WINDOWS_ROUTE_PRINT)

    info = detect_default_gateway()

    assert info.gateway == "10.197.106.52"
    assert info.interface == "10.197.106.180"
    assert info.metric == 25
    assert info.source == "windows-route-print"
    assert len(info.candidates) == 2


def test_detect_default_gateway_linux(monkeypatch, tmp_path):
    route_file = tmp_path / "route"
    route_file.write_text(PROC_NET_ROUTE, encoding="ascii")
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(gateway_mod, "Path", lambda _p: route_file)

    info = detect_default_gateway()

    assert info.gateway == "192.168.1.1"
    assert info.interface == "eth0"
    assert info.source == "proc-net-route"


def test_detect_default_gateway_darwin(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(gateway_mod, "_run_command", lambda args, timeout: NETSTAT_DARWIN)

    info = detect_default_gateway()

    assert info.gateway == "192.168.1.1"
    assert info.source == "netstat-route-table"


def test_detect_default_gateway_raises_when_no_default_route(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(
        gateway_mod, "_run_command", lambda args, timeout: "Active Routes:\nNone\n"
    )

    with pytest.raises(GatewayDetectionError, match="no IPv4 default route found"):
        detect_default_gateway()


def test_detect_default_gateway_raises_for_on_link_only(monkeypatch):
    text = (
        "Active Routes:\n"
        "  0.0.0.0  0.0.0.0  On-link  10.173.251.187  1\n"
    )
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(gateway_mod, "_run_command", lambda args, timeout: text)

    with pytest.raises(GatewayDetectionError, match="only on-link default routes"):
        detect_default_gateway()


def test_detect_default_gateway_raises_for_unsupported_platform(monkeypatch):
    monkeypatch.setattr(sys, "platform", "sunos5")

    with pytest.raises(GatewayDetectionError, match="unsupported platform"):
        detect_default_gateway()


def test_run_command_wraps_timeout(monkeypatch):
    def _boom(args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=list(args), timeout=kwargs.get("timeout", 0))

    monkeypatch.setattr(gateway_mod.subprocess, "run", _boom)

    with pytest.raises(GatewayDetectionError, match="failed to run"):
        gateway_mod._run_command(["route", "print", "-4"], 5.0)


def test_run_command_wraps_os_error(monkeypatch):
    def _boom(args, **kwargs):
        raise FileNotFoundError("route")

    monkeypatch.setattr(gateway_mod.subprocess, "run", _boom)

    with pytest.raises(GatewayDetectionError, match="failed to run"):
        gateway_mod._run_command(["route", "print", "-4"], 5.0)


def test_run_command_reports_nonzero_exit(monkeypatch):
    class _Result:
        returncode = 1
        stdout = b""
        stderr = b"boom"

    monkeypatch.setattr(gateway_mod.subprocess, "run", lambda args, **kwargs: _Result())

    with pytest.raises(GatewayDetectionError, match="exited with 1"):
        gateway_mod._run_command(["route", "print", "-4"], 5.0)

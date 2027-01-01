"""Tests for host ARP/neighbour cache parsing and platform dispatch (mocked, no network)."""

from __future__ import annotations

import subprocess
import sys
from datetime import datetime, timezone

import pytest

from app.adapters import arp
from app.adapters.arp import (
    ArpDiscoveryError,
    parse_ip_neigh,
    parse_macos_arp,
    parse_proc_net_arp,
    parse_windows_arp,
)
from app.core.devices import Confidence, DeviceObservation, DeviceSource

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

WINDOWS_ARP = """
Interface: 10.197.106.180 --- 0x13
  Internet Address      Physical Address      Type
  10.197.106.1          c8-3a-35-12-34-56     dynamic
  10.197.106.52         00-11-22-33-44-55     dynamic
  10.197.106.99         aa-bb-cc-dd-ee-ff     static
  10.197.106.255        ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  224.0.0.251           01-00-5e-00-00-fb     static
  239.255.255.250       01-00-5e-7f-ff-fa     static
  255.255.255.255       ff-ff-ff-ff-ff-ff     static

Interface: 192.168.50.2 --- 0x19
  Internet Address      Physical Address      Type
  192.168.50.1          0a-1b-2c-3d-4e-5f     dynamic
  192.168.50.77         00-00-00-00-00-00     dynamic
  192.168.50.78         incomplete            dynamic
  192.168.50.79
  192.168.50.80         gg-hh-ii-jj-kk-ll     dynamic
"""

PROC_NET_ARP = """IP address       HW type     Flags       HW address            Mask     Device
192.168.1.10     0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0
192.168.1.11     0x1         0x6         aa:bb:cc:dd:ee:02     *        eth0
192.168.1.12     0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.13     0x1         0x2         00:00:00:00:00:00     *        eth0
garbage line without columns
192.168.1.14     0x1         0x2         zz:bb:cc:dd:ee:03     *        eth0
192.168.1.15     0x1         nothex      aa:bb:cc:dd:ee:04     *        eth0
192.168.1.16     0x1         0x2         aa:bb:cc:dd:ee:05
"""

IP_NEIGH = """192.168.1.10 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE
192.168.1.11 dev eth0 lladdr aa:bb:cc:dd:ee:02 router STALE
192.168.1.12 dev eth0 lladdr aa:bb:cc:dd:ee:03 PERMANENT
192.168.1.13 dev eth0  FAILED
192.168.1.14 dev eth0  INCOMPLETE
192.168.1.15 dev eth0 lladdr 00:00:00:00:00:00 STALE
fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:04 router STALE
192.168.1.16 dev eth0 lladdr aa:bb:cc:dd:ee:05 DELAY
"""

MACOS_ARP = """? (192.168.1.1) at 0:1c:b3:aa:bb:01 on en0 ifscope [ethernet]
? (192.168.1.10) at aa:bb:cc:dd:ee:02 on en0 ifscope [ethernet]
? (192.168.1.50) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (192.168.1.60) at 2:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (192.168.1.61) at aa:bb:cc:dd:ee:03 on en0 ifscope [ethernet]
"""


# --- Windows `arp -a` ------------------------------------------------------


def test_parse_windows_arp_keeps_valid_unicast_entries_only():
    entries = parse_windows_arp(WINDOWS_ARP)

    assert [(e.ip_address, e.mac_address, e.entry_type) for e in entries] == [
        ("10.197.106.1", "c8:3a:35:12:34:56", "dynamic"),
        ("10.197.106.52", "00:11:22:33:44:55", "dynamic"),
        ("10.197.106.99", "aa:bb:cc:dd:ee:ff", "static"),
        ("192.168.50.1", "0a:1b:2c:3d:4e:5f", "dynamic"),
    ]


def test_parse_windows_arp_skips_broadcast_multicast_zero_and_incomplete_rows():
    entries = parse_windows_arp(WINDOWS_ARP)
    ips = {e.ip_address for e in entries}

    assert "10.197.106.255" not in ips  # subnet broadcast
    assert "224.0.0.22" not in ips and "224.0.0.251" not in ips  # multicast
    assert "255.255.255.255" not in ips
    assert "192.168.50.77" not in ips  # all-zero MAC placeholder
    assert "192.168.50.78" not in ips  # "incomplete"
    assert "192.168.50.79" not in ips  # truncated row
    assert "192.168.50.80" not in ips  # not a MAC


def test_parse_windows_arp_handles_empty_and_garbage_output():
    assert parse_windows_arp("") == []
    assert parse_windows_arp("no table here\n\n   \n") == []


# --- Linux /proc/net/arp ---------------------------------------------------


def test_parse_proc_net_arp_uses_complete_flag_and_permanent_type():
    entries = parse_proc_net_arp(PROC_NET_ARP)

    assert [(e.ip_address, e.mac_address, e.entry_type) for e in entries] == [
        ("192.168.1.10", "aa:bb:cc:dd:ee:01", "dynamic"),
        ("192.168.1.11", "aa:bb:cc:dd:ee:02", "static"),
    ]


def test_parse_proc_net_arp_skips_incomplete_and_invalid_rows():
    ips = {e.ip_address for e in parse_proc_net_arp(PROC_NET_ARP)}

    assert ips.isdisjoint({"192.168.1.12", "192.168.1.13", "192.168.1.14", "192.168.1.15", "192.168.1.16"})
    assert parse_proc_net_arp("") == []
    assert parse_proc_net_arp("IP address HW type Flags HW address Mask Device\n") == []


# --- Linux `ip neigh` ------------------------------------------------------


def test_parse_ip_neigh_reads_lladdr_and_state():
    entries = parse_ip_neigh(IP_NEIGH)

    assert [(e.ip_address, e.mac_address, e.entry_type, e.state) for e in entries] == [
        ("192.168.1.10", "aa:bb:cc:dd:ee:01", "dynamic", "reachable"),
        ("192.168.1.11", "aa:bb:cc:dd:ee:02", "dynamic", "stale"),
        ("192.168.1.12", "aa:bb:cc:dd:ee:03", "static", "permanent"),
        ("192.168.1.16", "aa:bb:cc:dd:ee:05", "dynamic", "delay"),
    ]


def test_parse_ip_neigh_skips_failed_incomplete_zero_mac_and_ipv6_rows():
    ips = {e.ip_address for e in parse_ip_neigh(IP_NEIGH)}

    assert ips.isdisjoint({"192.168.1.13", "192.168.1.14", "192.168.1.15", "fe80::1"})


# --- macOS `arp -an` -------------------------------------------------------


def test_parse_macos_arp_pads_short_octets_and_detects_permanent_entries():
    entries = parse_macos_arp(MACOS_ARP)

    assert [(e.ip_address, e.mac_address, e.entry_type) for e in entries] == [
        ("192.168.1.1", "00:1c:b3:aa:bb:01", "dynamic"),  # single-digit octets padded
        ("192.168.1.10", "aa:bb:cc:dd:ee:02", "dynamic"),
        ("192.168.1.60", "02:00:5e:00:00:fb", "static"),
        ("192.168.1.61", "aa:bb:cc:dd:ee:03", "dynamic"),
    ]


def test_parse_macos_arp_skips_incomplete_and_broadcast_rows():
    ips = {e.ip_address for e in parse_macos_arp(MACOS_ARP)}

    assert "192.168.1.50" not in ips  # (incomplete)
    assert "192.168.1.255" not in ips  # broadcast MAC
    assert parse_macos_arp("") == []


# --- platform dispatch (I/O mocked) ----------------------------------------


def test_windows_dispatch_runs_arp_a(monkeypatch):
    calls: list = []

    def fake_run(args, timeout):
        calls.append(list(args))
        return WINDOWS_ARP

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(arp, "_run_command", fake_run)

    result = arp.discover_arp_cache(timestamp=T0)

    assert calls == [["arp", "-a"]]
    assert result.method == "windows_arp"
    assert len(result.observations) == 4
    assert result.observations[0] == DeviceObservation(
        source=DeviceSource.ARP_CACHE,
        ip_address="10.197.106.1",
        mac_address="c8:3a:35:12:34:56",
        confidence=Confidence.HIGH,
        observed_at=T0,
        entry_type="dynamic",
    )


def test_linux_dispatch_reads_proc_net_arp(monkeypatch, tmp_path):
    route_file = tmp_path / "arp"
    route_file.write_text(PROC_NET_ARP, encoding="ascii")
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(arp, "Path", lambda _path: route_file)
    monkeypatch.setattr(arp, "_run_command", lambda args, timeout: pytest.fail("must not run a command"))

    result = arp.discover_arp_cache(timestamp=T0)

    assert result.method == "proc_net_arp"
    assert [o.ip_address for o in result.observations] == ["192.168.1.10", "192.168.1.11"]
    assert all(o.source is DeviceSource.ARP_CACHE and o.observed_at == T0 for o in result.observations)


def test_linux_dispatch_falls_back_to_ip_neigh_when_proc_is_unreadable(monkeypatch):
    class _MissingPath:
        def read_text(self, **_kwargs):
            raise FileNotFoundError("/proc/net/arp")

    calls: list = []

    def fake_run(args, timeout):
        calls.append(list(args))
        return IP_NEIGH

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(arp, "Path", lambda _path: _MissingPath())
    monkeypatch.setattr(arp, "_run_command", fake_run)

    result = arp.discover_arp_cache(timestamp=T0)

    assert calls == [["ip", "neigh", "show"]]
    assert result.method == "ip_neigh"
    assert [o.ip_address for o in result.observations] == [
        "192.168.1.10",
        "192.168.1.11",
        "192.168.1.12",
        "192.168.1.16",
    ]
    assert result.observations[0].state == "reachable"


def test_darwin_dispatch_runs_arp_an(monkeypatch):
    calls: list = []

    def fake_run(args, timeout):
        calls.append(list(args))
        return MACOS_ARP

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(arp, "_run_command", fake_run)

    result = arp.discover_arp_cache(timestamp=T0)

    assert calls == [["arp", "-an"]]
    assert result.method == "macos_arp"
    assert result.observations[0].ip_address == "192.168.1.1"


def test_unsupported_platform_raises(monkeypatch):
    monkeypatch.setattr(sys, "platform", "sunos5")

    with pytest.raises(ArpDiscoveryError, match="unsupported platform"):
        arp.discover_arp_cache(timestamp=T0)


def test_run_command_wraps_timeout_and_os_error(monkeypatch):
    def timeout(args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=list(args), timeout=kwargs.get("timeout", 0))

    monkeypatch.setattr(arp.subprocess, "run", timeout)
    with pytest.raises(ArpDiscoveryError, match="failed to run"):
        arp._run_command(["arp", "-a"], 5.0)

    def missing(args, **kwargs):
        raise FileNotFoundError("arp")

    monkeypatch.setattr(arp.subprocess, "run", missing)
    with pytest.raises(ArpDiscoveryError, match="failed to run"):
        arp._run_command(["arp", "-a"], 5.0)


def test_run_command_reports_nonzero_exit(monkeypatch):
    class _Result:
        returncode = 1
        stdout = b""
        stderr = b"boom"

    monkeypatch.setattr(arp.subprocess, "run", lambda args, **kwargs: _Result())

    with pytest.raises(ArpDiscoveryError, match="exited with 1"):
        arp._run_command(["arp", "-a"], 5.0)

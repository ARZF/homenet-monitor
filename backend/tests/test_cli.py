"""CLI tests: in-process with a fake Collector, plus subprocess checks for CWD/help/config."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app import cli
from app.adapters.per_device_traffic import AdapterHealth, PerDeviceTrafficCapabilities
from app.adapters.snmp.errors import HealthStatus
from app.core.config import IpfixSettings
from app.core.devices import Confidence, Device, DeviceObservation, DeviceSource, OnlineStatus
from app.schemas.collector import (
    CollectorError,
    CollectorResult,
    GatewaySummary,
    IpfixCollectorSummary,
    IpfixConfigView,
    SnmpSummary,
)
from app.schemas.devices import DeviceDiscoveryError, DeviceInventoryResult, SourceReport

BACKEND_DIR = Path(__file__).resolve().parents[1]
CLI_PATH = BACKEND_DIR / "app" / "cli.py"
T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def _result(*, complete: bool) -> CollectorResult:
    gateway = GatewaySummary(address="192.0.2.1", interface="eth0", source="windows-route-print")
    if complete:
        return CollectorResult(
            collected_at=T0,
            gateway=gateway,
            snmp=SnmpSummary(
                host="198.51.100.7", port=161, version="2c", available=True, status=HealthStatus.OK
            ),
        )
    return CollectorResult(
        collected_at=T0,
        gateway=gateway,
        snmp=SnmpSummary(
            host="198.51.100.7", port=161, version="2c", available=False, status=HealthStatus.TIMEOUT
        ),
        errors=[
            CollectorError(
                stage="snmp_health",
                operation="health_check",
                status="timeout",
                detail="no SNMP response received before timeout",
            )
        ],
    )


class _FakeCollector:
    """Stands in for Collector: same collect()/poll() interface, no network, no sleeping."""

    instances: list["_FakeCollector"] = []
    results: list[CollectorResult] = []
    poll_arguments: list[dict] = []
    config_error: str | None = None

    def __init__(self) -> None:
        type(self).instances.append(self)
        self._queue = list(type(self).results)

    def _next(self) -> CollectorResult:
        if type(self).config_error is not None:
            return CollectorResult(
                collected_at=T0,
                errors=[
                    CollectorError(
                        stage="config",
                        operation="load_snmp_settings",
                        status="configuration_error",
                        detail=type(self).config_error,
                    )
                ],
            )
        return self._queue.pop(0) if len(self._queue) > 1 else self._queue[0]

    async def collect(self) -> CollectorResult:
        return self._next()

    async def poll(self, *, interval, iterations=None, sleep=None):
        type(self).poll_arguments.append({"interval": interval, "iterations": iterations})
        count = 0
        while True:
            yield self._next()
            count += 1
            if iterations is not None and count >= iterations:
                return


@pytest.fixture
def fake_collector(monkeypatch):
    _FakeCollector.instances = []
    _FakeCollector.results = []
    _FakeCollector.poll_arguments = []
    _FakeCollector.config_error = None
    monkeypatch.setattr(cli, "Collector", _FakeCollector)
    return _FakeCollector


# --- one-shot --------------------------------------------------------------


def test_oneshot_prints_json_and_returns_zero_when_complete(fake_collector, capsys):
    fake_collector.results = [_result(complete=True)]

    code = cli.main([])

    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["schema_version"] == "1"
    assert payload["gateway"]["address"] == "192.0.2.1"
    assert payload["snmp"]["host"] == "198.51.100.7"
    assert payload["complete"] is True
    assert len(fake_collector.instances) == 1
    assert fake_collector.poll_arguments == []  # one-shot never polls


def test_oneshot_prints_json_and_returns_one_when_incomplete(fake_collector, capsys):
    fake_collector.results = [_result(complete=False)]

    code = cli.main([])

    captured = capsys.readouterr()
    assert code == 1
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["complete"] is False
    assert payload["gateway"]["address"] == "192.0.2.1"  # gateway preserved
    assert payload["errors"][0]["stage"] == "snmp_health"


def test_configuration_error_is_reported_on_stderr_without_stdout(fake_collector, capsys):
    fake_collector.config_error = "invalid SNMP configuration: HOMENET_SNMP_HOST: Field required"

    code = cli.main([])

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "error:" in captured.err
    assert "HOMENET_SNMP_HOST" in captured.err


# --- polling ---------------------------------------------------------------


def test_polling_prints_one_json_object_per_line(fake_collector, capsys):
    fake_collector.results = [_result(complete=True)]

    code = cli.main(["--interval", "30", "--iterations", "2"])

    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    lines = captured.out.strip().splitlines()
    assert len(lines) == 2
    for line in lines:
        payload = json.loads(line)
        assert payload["schema_version"] == "1"
        assert payload["complete"] is True
    assert fake_collector.poll_arguments == [{"interval": 30.0, "iterations": 2}]
    assert len(fake_collector.instances) == 1  # one collector keeps the in-memory baseline


def test_polling_configuration_error_exits_two(fake_collector, capsys):
    fake_collector.config_error = "invalid SNMP configuration: HOMENET_SNMP_HOST: Field required"

    code = cli.main(["--interval", "5", "--iterations", "3"])

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "configuration" in captured.err
    assert "HOMENET_SNMP_HOST" in captured.err


# --- usage errors ----------------------------------------------------------


@pytest.mark.parametrize("interval", ["0", "-5", "nan", "inf"])
def test_invalid_polling_interval_is_rejected(fake_collector, capsys, interval):
    code = cli.main(["--interval", interval])

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "positive number of seconds" in captured.err
    assert fake_collector.instances == []  # rejected before any collection starts


def test_iterations_without_interval_and_zero_iterations_are_rejected(fake_collector, capsys):
    assert cli.main(["--iterations", "2"]) == 2
    assert "--interval" in capsys.readouterr().err

    assert cli.main(["--interval", "5", "--iterations", "0"]) == 2
    assert "at least 1" in capsys.readouterr().err
    assert fake_collector.instances == []


def test_non_numeric_interval_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--interval", "abc"])

    assert exc_info.value.code == 2
    assert "invalid float value" in capsys.readouterr().err


# --- subprocess: works from any working directory, real config errors -----


def _run_cli(*args: str, cwd: Path, env_extra: dict | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    for key in list(env):
        if key.startswith(("HOMENET_SNMP_", "HOMENET_IPFIX_")):
            env.pop(key)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )


def test_cli_script_runs_from_any_working_directory(tmp_path):
    completed = _run_cli(str(CLI_PATH), "--help", cwd=tmp_path)

    assert completed.returncode == 0, completed.stderr
    assert "usage: homenet-monitor" in completed.stdout
    assert "--interval" in completed.stdout
    assert "devices" in completed.stdout
    assert "collect" in completed.stdout


def test_cli_module_runs_from_backend_directory(tmp_path):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(BACKEND_DIR)
    completed = subprocess.run(
        [sys.executable, "-m", "app.cli", "--help"],
        cwd=BACKEND_DIR,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )

    assert completed.returncode == 0, completed.stderr
    assert "usage: homenet-monitor" in completed.stdout


def test_cli_subprocess_reports_configuration_error_clearly(tmp_path):
    # Empty env values override any developer backend/.env, so the result is deterministic.
    completed = _run_cli(
        str(CLI_PATH),
        cwd=tmp_path,
        env_extra={"HOMENET_SNMP_HOST": "", "HOMENET_SNMP_COMMUNITY": ""},
    )

    assert completed.returncode == 2
    assert completed.stdout == ""
    assert "configuration" in completed.stderr.lower()
    assert "HOMENET_SNMP_HOST" in completed.stderr
    assert "HOMENET_SNMP_COMMUNITY" in completed.stderr


# --- devices command -------------------------------------------------------


def _device() -> Device:
    observation = DeviceObservation(
        source=DeviceSource.ARP_CACHE,
        ip_address="192.168.1.10",
        mac_address="a8:bb:cc:dd:ee:01",
        confidence=Confidence.HIGH,
        observed_at=T0,
        entry_type="dynamic",
    )
    return Device(
        device_id="mac:a8:bb:cc:dd:ee:01",
        mac_address="a8:bb:cc:dd:ee:01",
        mac_locally_administered=False,
        ip_addresses=["192.168.1.10"],
        sources=[DeviceSource.ARP_CACHE],
        observations=[observation],
        confidence=Confidence.HIGH,
        online_status=OnlineStatus.UNKNOWN,
        discovery_timestamp=T0,
    )


def _inventory_result(*, devices=(), errors=(), truncated=False) -> DeviceInventoryResult:
    return DeviceInventoryResult(
        collected_at=T0,
        devices=list(devices),
        sources=[
            SourceReport(
                source=DeviceSource.ARP_CACHE,
                status="ok" if devices else "empty",
                observations=len(devices),
                detail="method: windows_arp",
            ),
            SourceReport(
                source=DeviceSource.DHCP_LEASES,
                status="not_configured",
                detail="no DHCP lease provider is implemented or configured",
            ),
        ],
        errors=list(errors),
        truncated=truncated,
    )


class _FakeInventory:
    """Stands in for DeviceInventory: same collect() interface, no ARP or SNMP access."""

    instances: list["_FakeInventory"] = []
    result: DeviceInventoryResult | None = None

    def __init__(self) -> None:
        type(self).instances.append(self)

    async def collect(self) -> DeviceInventoryResult:
        assert type(self).result is not None
        return type(self).result


@pytest.fixture
def fake_inventory(monkeypatch):
    _FakeInventory.instances = []
    _FakeInventory.result = None
    monkeypatch.setattr(cli, "DeviceInventory", _FakeInventory)
    return _FakeInventory


def test_devices_command_prints_inventory_json(fake_inventory, capsys):
    fake_inventory.result = _inventory_result(devices=[_device()])

    code = cli.main(["devices"])

    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["schema_version"] == "1"
    assert payload["traffic_attribution_available"] is False
    assert [device["device_id"] for device in payload["devices"]] == ["mac:a8:bb:cc:dd:ee:01"]
    assert payload["devices"][0]["ip_addresses"] == ["192.168.1.10"]
    assert payload["devices"][0]["online_status"] == "unknown"
    assert payload["conflicts"] == []
    assert payload["errors"] == []
    assert len(fake_inventory.instances) == 1


def test_devices_command_with_no_devices_is_a_clear_empty_report(fake_inventory, capsys):
    fake_inventory.result = _inventory_result()

    code = cli.main(["devices"])

    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["devices"] == []
    assert payload["errors"] == []
    assert [(report["source"], report["status"]) for report in payload["sources"]] == [
        ("arp_cache", "empty"),
        ("dhcp_leases", "not_configured"),
    ]


def test_devices_command_returns_one_when_a_source_reported_errors(fake_inventory, capsys):
    fake_inventory.result = _inventory_result(
        devices=[_device()],
        errors=[
            DeviceDiscoveryError(
                stage="arp_cache",
                operation="discover_arp_cache",
                status="arp_cache_unavailable",
                detail="failed to run arp -a: timed out",
            )
        ],
    )

    code = cli.main(["devices"])

    captured = capsys.readouterr()
    assert code == 1
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["devices"][0]["device_id"] == "mac:a8:bb:cc:dd:ee:01"  # JSON is still printed
    assert payload["errors"][0]["stage"] == "arp_cache"


def test_devices_command_rejects_collector_options(fake_inventory, capsys):
    assert cli.main(["devices", "--interval", "5"]) == 2
    assert "--interval" in capsys.readouterr().err

    assert cli.main(["devices", "--iterations", "2"]) == 2
    assert "--interval" in capsys.readouterr().err

    assert fake_inventory.instances == []  # rejected before any inventory ran


def test_collect_command_can_be_named_explicitly(fake_collector, capsys):
    fake_collector.results = [_result(complete=True)]

    code = cli.main(["collect"])

    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(captured.out)["schema_version"] == "1"
    assert len(fake_collector.instances) == 1


# --- IPFIX commands --------------------------------------------------------


def _ipfix_settings(**overrides) -> IpfixSettings:
    values = {
        "enabled": True,
        "bind_host": "127.0.0.1",
        "bind_port": 4739,
        "local_subnets": ["192.168.1.0/24"],
        "router_addresses": ["192.168.1.1"],
    }
    values.update(overrides)
    return IpfixSettings(_env_file=None, **values)


def test_ipfix_config_command_disabled_by_default_is_safe_json(monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_ipfix_settings", lambda: IpfixSettings(_env_file=None))
    monkeypatch.setenv("HOMENET_SNMP_COMMUNITY", "never-leak-this")

    code = cli.main(["ipfix-config"])

    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["enabled"] is False
    assert payload["configured"] is False
    assert payload["config"]["bind_host"] is None
    assert payload["config"]["bind_port"] is None
    assert payload["config"]["local_subnets"] == []
    assert any("not the exporter or router address" in note for note in payload["notes"])
    assert "never-leak-this" not in captured.out


def test_ipfix_config_command_enabled_shows_safe_configuration(monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_ipfix_settings", lambda: _ipfix_settings())
    monkeypatch.setenv("HOMENET_SNMP_COMMUNITY", "never-leak-this")

    code = cli.main(["ipfix-config"])

    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["enabled"] is True
    assert payload["configured"] is True
    assert payload["config"] == {
        "enabled": True,
        "bind_host": "127.0.0.1",
        "bind_port": 4739,
        "local_subnets": ["192.168.1.0/24"],
        "router_addresses": ["192.168.1.1"],
        "allowed_exporters": [],
        "template_lifetime_seconds": 1800.0,
        "collection_interval_seconds": 30.0,
        "inventory_refresh_seconds": 300.0,
        "max_datagram_bytes": 65535,
        "max_exporters": 256,
        "max_templates_per_exporter": 512,
        "duplicate_window": 64,
    }
    assert "never-leak-this" not in captured.out


def test_ipfix_config_command_invalid_configuration_exits_two(monkeypatch, capsys):
    error = None
    try:
        IpfixSettings(_env_file=None, enabled=True)
    except Exception as exc:  # ValidationError
        error = exc

    def bad_loader():
        raise error

    monkeypatch.setattr(cli, "load_ipfix_settings", bad_loader)

    code = cli.main(["ipfix-config"])

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "HOMENET_IPFIX_BIND_HOST" in captured.err
    assert "HOMENET_IPFIX_BIND_PORT" in captured.err
    assert "HOMENET_IPFIX_LOCAL_SUBNETS" in captured.err


def test_ipfix_commands_reject_collector_polling_options(capsys):
    assert cli.main(["ipfix-config", "--interval", "5"]) == 2
    assert "--interval" in capsys.readouterr().err
    assert cli.main(["ipfix-status", "--iterations", "2"]) == 2
    assert "--interval" in capsys.readouterr().err


def test_ipfix_status_disabled_reports_json_without_starting_adapter(monkeypatch, capsys):
    monkeypatch.setenv("HOMENET_IPFIX_ENABLED", "false")
    monkeypatch.setenv("HOMENET_IPFIX_BIND_HOST", "")
    monkeypatch.setenv("HOMENET_IPFIX_BIND_PORT", "")
    monkeypatch.setenv("HOMENET_IPFIX_LOCAL_SUBNETS", "")
    monkeypatch.setenv("HOMENET_SNMP_COMMUNITY", "never-leak-this")

    code = cli.main(["ipfix-status"])

    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["enabled"] is False
    assert payload["status"] == "disabled"
    assert payload["configured"] is False
    assert payload["health"]["healthy"] is False
    assert payload["capabilities"]["per_device_traffic"] is False
    assert payload["samples"] == []
    assert "never-leak-this" not in captured.out


def test_ipfix_status_enabled_healthy_receiver_json_and_socket_cleanup(monkeypatch, capsys):
    probe = __import__("socket").socket(__import__("socket").AF_INET, __import__("socket").SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    monkeypatch.setenv("HOMENET_IPFIX_ENABLED", "true")
    monkeypatch.setenv("HOMENET_IPFIX_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("HOMENET_IPFIX_BIND_PORT", str(port))
    monkeypatch.setenv("HOMENET_IPFIX_LOCAL_SUBNETS", "10.0.0.0/24")
    monkeypatch.setenv("HOMENET_IPFIX_ROUTER_ADDRESSES", "10.0.0.1")
    monkeypatch.setenv("HOMENET_SNMP_COMMUNITY", "never-leak-this")

    code = cli.main(["ipfix-status"])

    captured = capsys.readouterr()
    assert code == 0, captured.stderr
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["enabled"] is True
    assert payload["status"] == "receiver_healthy_no_attributable_traffic"
    assert payload["configured"] is True
    assert payload["health"]["healthy"] is True
    assert payload["capabilities"]["per_device_traffic"] is False
    assert payload["config"]["bind_port"] == port
    assert "never-leak-this" not in captured.out

    # The receiver socket was closed on exit: the same port can be bound again.
    check = __import__("socket").socket(__import__("socket").AF_INET, __import__("socket").SOCK_DGRAM)
    try:
        check.bind(("127.0.0.1", port))
    finally:
        check.close()


def test_ipfix_status_receiver_unavailable_prints_json_and_exits_one(monkeypatch, capsys):
    blocker = __import__("socket").socket(__import__("socket").AF_INET, __import__("socket").SOCK_DGRAM)
    blocker.bind(("127.0.0.1", 0))
    port = blocker.getsockname()[1]
    try:
        monkeypatch.setenv("HOMENET_IPFIX_ENABLED", "true")
        monkeypatch.setenv("HOMENET_IPFIX_BIND_HOST", "127.0.0.1")
        monkeypatch.setenv("HOMENET_IPFIX_BIND_PORT", str(port))
        monkeypatch.setenv("HOMENET_IPFIX_LOCAL_SUBNETS", "10.0.0.0/24")
        monkeypatch.setenv("HOMENET_SNMP_COMMUNITY", "never-leak-this")

        code = cli.main(["ipfix-status"])
    finally:
        blocker.close()

    captured = capsys.readouterr()
    assert code == 1
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["status"] == "receiver_unavailable"
    assert payload["enabled"] is True
    assert payload["health"]["healthy"] is False
    assert "cannot bind UDP receiver" in payload["health"]["detail"]
    assert "never-leak-this" not in captured.out


def test_cli_collect_with_ipfix_summary_prints_normalized_json(fake_collector, capsys):
    result = _result(complete=True)
    summary = IpfixCollectorSummary(
        enabled=True,
        status="traffic_observed_sampled",
        configured=True,
        adapter="ipfix-flow-receiver",
        config=IpfixConfigView(
            enabled=True,
            bind_host="127.0.0.1",
            bind_port=4739,
            local_subnets=["192.168.1.0/24"],
        ),
        health=AdapterHealth(healthy=True, detail="listening"),
        capabilities=PerDeviceTrafficCapabilities(
            adapter="ipfix-flow-receiver", configured=True
        ),
    )
    monkeypatch_result = result.model_copy(update={"ipfix": summary})
    fake_collector.results = [monkeypatch_result]

    code = cli.main(["collect"])

    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["ipfix"]["status"] == "traffic_observed_sampled"
    assert payload["ipfix"]["samples"] == []
    assert payload["traffic"]["measurement_scope"] == "interface"


def test_polling_keyboard_interrupt_returns_130_and_stops_collector(monkeypatch, capsys):
    state = {"stopped": False}

    class _InterruptCollector:
        def __init__(self) -> None:
            self.instances = 1

        async def collect(self):
            return _result(complete=True)

        async def poll(self, *, interval, iterations=None, sleep=None):
            yield _result(complete=True)
            raise KeyboardInterrupt

        async def stop(self) -> None:
            state["stopped"] = True

    monkeypatch.setattr(cli, "Collector", _InterruptCollector)

    code = cli.main(["--interval", "5"])

    captured = capsys.readouterr()
    assert code == 130
    lines = [line for line in captured.out.strip().splitlines() if line]
    assert len(lines) == 1
    assert json.loads(lines[0])["complete"] is True
    assert state["stopped"] is True


def test_cli_subprocess_ipfix_config_reads_env_without_secrets(tmp_path):
    completed = _run_cli(
        str(CLI_PATH),
        "ipfix-config",
        cwd=tmp_path,
        env_extra={
            "HOMENET_IPFIX_ENABLED": "true",
            "HOMENET_IPFIX_BIND_HOST": "127.0.0.1",
            "HOMENET_IPFIX_BIND_PORT": "4739",
            "HOMENET_IPFIX_LOCAL_SUBNETS": "192.168.1.0/24",
            "HOMENET_IPFIX_ROUTER_ADDRESSES": "192.168.1.1",
            "HOMENET_SNMP_COMMUNITY": "never-leak-this",
        },
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    payload = json.loads(completed.stdout)
    assert payload["enabled"] is True
    assert payload["config"]["bind_port"] == 4739
    assert payload["config"]["local_subnets"] == ["192.168.1.0/24"]
    assert "never-leak-this" not in completed.stdout


def test_cli_subprocess_ipfix_status_missing_configuration_exits_two(tmp_path):
    completed = _run_cli(
        str(CLI_PATH),
        "ipfix-status",
        cwd=tmp_path,
        env_extra={"HOMENET_IPFIX_ENABLED": "true"},
    )

    assert completed.returncode == 2
    assert completed.stdout == ""
    assert "HOMENET_IPFIX_" in completed.stderr

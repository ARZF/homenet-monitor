"""IPFIX configuration, Collector integration, lifecycle and synthetic-datagram tests."""

from __future__ import annotations

import asyncio
import json
import socket
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.adapters.flow.ipfix import ExporterKey, IpfixDiagnostic
from app.adapters.flow.ipfix_adapter import IpfixTrafficAdapter
from app.adapters.flow.receiver import IpfixReceiverError
from app.adapters.per_device_traffic import AdapterHealth, PerDeviceTrafficCapabilities
from app.core.config import (
    IpfixSettings,
    ipfix_config_error_detail,
    load_ipfix_settings,
)
from app.core.device_traffic import (
    AttributionBasis,
    DeviceIdentityBasis,
    DeviceTrafficSample,
    DeviceTrafficSource,
    TrafficCoverage,
    TrafficDirection,
    TrafficReliability,
)
from app.core.devices import Confidence
from app.schemas.collector import CollectorResult
from app.schemas.devices import DeviceDiscoveryError, DeviceInventoryResult
from app.services.collector import Collector
from tests import ipfix_builder as b
from tests.snmp_fakes import settings
from tests.test_cli import _device as _sample_device
from tests.test_collector import (
    SNMP_HOST,
    T0,
    _Clock,
    _counter_columns,
    _gateway_info,
    _install_full_snmp,
    _interface_columns,
)

IPFIX_ENV_KEYS = [
    "HOMENET_IPFIX_ENABLED",
    "HOMENET_IPFIX_BIND_HOST",
    "HOMENET_IPFIX_BIND_PORT",
    "HOMENET_IPFIX_LOCAL_SUBNETS",
    "HOMENET_IPFIX_ROUTER_ADDRESSES",
    "HOMENET_IPFIX_TEMPLATE_LIFETIME_SECONDS",
    "HOMENET_IPFIX_COLLECTION_INTERVAL_SECONDS",
    "HOMENET_IPFIX_INVENTORY_REFRESH_SECONDS",
    "HOMENET_IPFIX_MAX_DATAGRAM_BYTES",
    "HOMENET_IPFIX_MAX_EXPORTERS",
    "HOMENET_IPFIX_MAX_TEMPLATES_PER_EXPORTER",
    "HOMENET_IPFIX_DUPLICATE_WINDOW",
]
DEVICE_A = "mac:a8:bb:cc:dd:ee:01"
FLOW_FIELDS = [(1, 8), (8, 4), (12, 4)]
SAMPLING_OPTIONS_FIELDS = [(143, 4), (305, 4), (306, 4), (304, 2)]


@pytest.fixture(autouse=True)
def clean_ipfix_env(monkeypatch):
    for key in IPFIX_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def _settings(**overrides) -> IpfixSettings:
    values = {
        "enabled": True,
        "bind_host": "127.0.0.1",
        "bind_port": 4739,
        "local_subnets": ["192.168.1.0/24"],
        "router_addresses": ["192.168.1.1"],
        "inventory_refresh_seconds": 60.0,
        "collection_interval_seconds": 5.0,
        "template_lifetime_seconds": 120.0,
    }
    values.update(overrides)
    return IpfixSettings(_env_file=None, **values)


def _snmp_full(monkeypatch, resolve_varbind) -> None:
    columns = {
        **_interface_columns(resolve_varbind),
        **_counter_columns(resolve_varbind, {1: 1000, 2: 2000}, {1: 3000, 2: 4000}),
    }
    _install_full_snmp(monkeypatch, resolve_varbind, columns=columns)


def _inventory_result(devices=(), *, errors=(), truncated=False, collected_at=T0):
    return DeviceInventoryResult(
        collected_at=collected_at,
        devices=list(devices),
        errors=list(errors),
        truncated=truncated,
    )


class _InventoryProvider:
    def __init__(self, *results, error: Exception | None = None) -> None:
        self.results = list(results)
        self.error = error
        self.calls = 0

    async def __call__(self):
        self.calls += 1
        if self.error is not None:
            raise self.error
        if len(self.results) > 1:
            return self.results.pop(0)
        return self.results[0]


def _capabilities(reliability_modes=(), *, per_device: bool = True) -> PerDeviceTrafficCapabilities:
    if not per_device:
        return PerDeviceTrafficCapabilities(adapter="ipfix-flow-receiver", configured=True)
    return PerDeviceTrafficCapabilities(
        adapter="ipfix-flow-receiver",
        configured=True,
        per_device_traffic=True,
        supported_sources=[DeviceTrafficSource.IPFIX],
        supported_directions=[TrafficDirection.UPLOAD, TrafficDirection.DOWNLOAD],
        reliability_modes=list(reliability_modes) or [TrafficReliability.UNKNOWN],
        separates_lan_local_traffic=True,
        identity_basis=DeviceIdentityBasis.IP,
    )


def _sample(
    *,
    reliability=TrafficReliability.EXACT,
    direction=TrafficDirection.UPLOAD,
    bytes_=1000,
    device_id=DEVICE_A,
) -> DeviceTrafficSample:
    return DeviceTrafficSample(
        device_id=device_id,
        source=DeviceTrafficSource.IPFIX,
        attribution_basis=AttributionBasis.PRE_NAT_LAN_FLOW,
        direction=direction,
        bytes=bytes_,
        timestamp=T0,
        reliability=reliability,
        confidence=Confidence.MEDIUM,
        coverage=TrafficCoverage.UNKNOWN,
        adapter="ipfix-flow-receiver",
    )


class FakeIpfixAdapter:
    name = "ipfix-flow-receiver"

    def __init__(
        self,
        *,
        capabilities: PerDeviceTrafficCapabilities | None = None,
        healthy: bool = True,
        samples=(),
        diagnostics=(),
        ignored_flow_counts=None,
        start_error: Exception | None = None,
        stop_error: Exception | None = None,
        collect_error: Exception | None = None,
        health_error: Exception | None = None,
    ) -> None:
        self._capabilities = capabilities or _capabilities(per_device=False)
        self._healthy = healthy
        self._samples = list(samples)
        self._diagnostics = list(diagnostics)
        self._ignored = dict(ignored_flow_counts or {})
        self.start_error = start_error
        self.stop_error = stop_error
        self.collect_error = collect_error
        self.health_error = health_error
        self.running = False
        self.start_calls = 0
        self.stop_calls = 0
        self.health_calls = 0
        self.capability_calls = 0
        self.collect_calls = 0

    async def start(self) -> None:
        self.start_calls += 1
        if self.start_error is not None:
            raise self.start_error
        self.running = True

    async def stop(self) -> None:
        self.stop_calls += 1
        self.running = False
        if self.stop_error is not None:
            raise self.stop_error

    async def health_check(self) -> AdapterHealth:
        self.health_calls += 1
        if self.health_error is not None:
            raise self.health_error
        healthy = self.running and self._healthy
        return AdapterHealth(healthy=healthy, detail="fake IPFIX health")

    async def capabilities(self) -> PerDeviceTrafficCapabilities:
        self.capability_calls += 1
        return self._capabilities

    async def collect(self):
        self.collect_calls += 1
        if self.collect_error is not None:
            raise self.collect_error
        return list(self._samples)

    @property
    def diagnostics(self):
        return list(self._diagnostics)

    @property
    def ignored_flow_counts(self):
        return dict(self._ignored)


def _make_collector(
    *,
    ipfix_settings_loader,
    adapter: FakeIpfixAdapter | None = None,
    factory=None,
    inventory_provider=None,
    clock=None,
):
    created: list[dict] = []

    def default_factory(config, devices):
        created.append({"config": config, "devices": devices, "adapter": adapter})
        return adapter

    collector = Collector(
        gateway_detector=_gateway_info,
        settings_loader=lambda: settings(host=SNMP_HOST),
        clock=clock or (lambda: T0),
        ipfix_settings_loader=ipfix_settings_loader,
        ipfix_adapter_factory=factory or default_factory,
        inventory_provider=inventory_provider or _InventoryProvider(_inventory_result([_sample_device()])),
    )
    return collector, created


# --- configuration ----------------------------------------------------------


def test_ipfix_disabled_by_default():
    settings = IpfixSettings(_env_file=None)

    assert settings.enabled is False
    assert settings.bind_host is None
    assert settings.bind_port is None
    assert settings.local_subnets == []
    assert settings.router_addresses == []
    assert settings.template_lifetime_seconds == 1800.0
    assert settings.inventory_refresh_seconds == 300.0
    assert settings.collection_interval_seconds == 30.0
    assert settings.max_datagram_bytes == 65535
    assert settings.max_exporters == 256
    assert settings.max_templates_per_exporter == 512
    assert settings.duplicate_window == 64


def test_ipfix_load_default_is_disabled_and_does_not_require_snmp(monkeypatch):
    settings = load_ipfix_settings()

    assert settings.enabled is False


@pytest.mark.parametrize(
    "subnets",
    [
        "10.0.0.0/24,192.168.50.0/25",
        '["10.0.0.0/24", "192.168.50.0/25"]',
    ],
)
def test_ipfix_valid_explicit_configuration_from_environment(monkeypatch, subnets):
    monkeypatch.setenv("HOMENET_IPFIX_ENABLED", "true")
    monkeypatch.setenv("HOMENET_IPFIX_BIND_HOST", " 127.0.0.1 ")
    monkeypatch.setenv("HOMENET_IPFIX_BIND_PORT", "4739")
    monkeypatch.setenv("HOMENET_IPFIX_LOCAL_SUBNETS", subnets)
    monkeypatch.setenv("HOMENET_IPFIX_ROUTER_ADDRESSES", "10.0.0.1, 192.168.50.1")
    monkeypatch.setenv("HOMENET_IPFIX_ALLOWED_EXPORTERS", "192.0.2.10, 192.0.2.11")
    monkeypatch.setenv("HOMENET_IPFIX_TEMPLATE_LIFETIME_SECONDS", "120")
    monkeypatch.setenv("HOMENET_IPFIX_COLLECTION_INTERVAL_SECONDS", "10")
    monkeypatch.setenv("HOMENET_IPFIX_INVENTORY_REFRESH_SECONDS", "30")
    monkeypatch.setenv("HOMENET_IPFIX_MAX_DATAGRAM_BYTES", "8192")
    monkeypatch.setenv("HOMENET_IPFIX_MAX_EXPORTERS", "10")
    monkeypatch.setenv("HOMENET_IPFIX_MAX_TEMPLATES_PER_EXPORTER", "20")
    monkeypatch.setenv("HOMENET_IPFIX_DUPLICATE_WINDOW", "5")

    settings = IpfixSettings(_env_file=None)

    assert settings.enabled is True
    assert settings.bind_host == "127.0.0.1"
    assert settings.bind_port == 4739
    assert [str(net) for net in settings.local_subnets] == ["10.0.0.0/24", "192.168.50.0/25"]
    assert [str(addr) for addr in settings.router_addresses] == ["10.0.0.1", "192.168.50.1"]
    assert [str(addr) for addr in settings.allowed_exporters] == ["192.0.2.10", "192.0.2.11"]
    assert settings.template_lifetime_seconds == 120.0
    assert settings.collection_interval_seconds == 10.0
    assert settings.inventory_refresh_seconds == 30.0
    assert settings.max_datagram_bytes == 8192
    assert settings.max_exporters == 10
    assert settings.max_templates_per_exporter == 20
    assert settings.duplicate_window == 5


def test_ipfix_missing_required_configuration_when_enabled():
    with pytest.raises(ValidationError) as exc_info:
        IpfixSettings(_env_file=None, enabled=True)

    detail = ipfix_config_error_detail(exc_info.value)
    for env_name in (
        "HOMENET_IPFIX_BIND_HOST",
        "HOMENET_IPFIX_BIND_PORT",
        "HOMENET_IPFIX_LOCAL_SUBNETS",
    ):
        assert env_name in detail
    assert "invalid IPFIX configuration" in detail


@pytest.mark.parametrize(
    "overrides",
    [
        {"local_subnets": ["not-a-subnet"]},
        {"local_subnets": ["2001:db8::/32"]},  # IPv6 subnets are unsupported for classification
        {"router_addresses": ["not-an-ip"]},
        {"allowed_exporters": ["not-an-ip"]},
        {"allowed_exporters": ["2001:db8::1"]},
        {"bind_port": 0},
        {"bind_port": 65536},
        {"bind_host": "   "},
        {"template_lifetime_seconds": 0},
        {"collection_interval_seconds": -1},
        {"inventory_refresh_seconds": 0},
        {"max_datagram_bytes": 8},
        {"max_exporters": 0},
        {"max_templates_per_exporter": 0},
        {"duplicate_window": -1},
    ],
)
def test_ipfix_invalid_configuration_is_rejected(overrides):
    with pytest.raises(ValidationError):
        _settings(**overrides)


def test_ipfix_invalid_environment_value_detail_names_env_var(monkeypatch):
    monkeypatch.setenv("HOMENET_IPFIX_ENABLED", "true")
    monkeypatch.setenv("HOMENET_IPFIX_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("HOMENET_IPFIX_BIND_PORT", "not-a-port")
    monkeypatch.setenv("HOMENET_IPFIX_LOCAL_SUBNETS", "10.0.0.0/24")

    with pytest.raises(ValidationError) as exc_info:
        IpfixSettings(_env_file=None)

    detail = ipfix_config_error_detail(exc_info.value)
    assert "HOMENET_IPFIX_BIND_PORT" in detail
    assert "not-a-port" not in detail


def test_ipfix_disabled_with_partial_configuration_is_valid():
    settings = IpfixSettings(_env_file=None, enabled=False, bind_port=4739)

    assert settings.enabled is False
    assert settings.bind_port == 4739
    assert settings.bind_host is None


# --- lifecycle / collector --------------------------------------------------


async def test_collector_ipfix_disabled_preserves_existing_output_and_never_starts_adapter(
    monkeypatch, resolve_varbind
):
    _snmp_full(monkeypatch, resolve_varbind)
    provider = _InventoryProvider(_inventory_result([_sample_device()]))

    def forbidden_factory(config, devices):
        raise AssertionError("adapter factory must not be called while IPFIX is disabled")

    collector = Collector(
        gateway_detector=_gateway_info,
        settings_loader=lambda: settings(host=SNMP_HOST),
        clock=lambda: T0,
        ipfix_settings_loader=lambda: IpfixSettings(_env_file=None),
        ipfix_adapter_factory=forbidden_factory,
        inventory_provider=provider,
    )
    result = await collector.collect()

    assert result.ipfix is None
    assert provider.calls == 0
    assert result.complete is True
    payload = json.loads(result.model_dump_json())
    assert "ipfix" not in payload
    assert list(payload) == [
        "schema_version",
        "collected_at",
        "gateway",
        "snmp",
        "system",
        "interfaces",
        "capabilities",
        "traffic",
        "unsupported_oids",
        "truncated",
        "warnings",
        "errors",
        "complete",
    ]
    # Existing interface traffic/delta fields are untouched.
    assert payload["traffic"]["measurement_scope"] == "interface"
    assert payload["capabilities"]["per_device_traffic"] is False


async def test_collector_ipfix_enabled_adds_samples_and_keeps_interface_section_separate(
    monkeypatch, resolve_varbind
):
    _snmp_full(monkeypatch, resolve_varbind)
    adapter = FakeIpfixAdapter(
        capabilities=_capabilities([TrafficReliability.EXACT]),
        samples=[_sample(reliability=TrafficReliability.EXACT, bytes_=1234)],
        diagnostics=[
            IpfixDiagnostic(
                code="biflow_unsupported",
                detail="biflow rejected",
                exporter=ExporterKey("192.0.2.10", 4739, 0),
                template_id=1024,
            )
        ],
        ignored_flow_counts={"lan_local": 2},
    )
    provider = _InventoryProvider(_inventory_result([_sample_device()]))
    collector, created = _make_collector(
        ipfix_settings_loader=lambda: _settings(), adapter=adapter, inventory_provider=provider
    )

    result = await collector.collect()

    assert len(created) == 1
    config = created[0]["config"]
    assert (config.bind_host, config.bind_port) == ("127.0.0.1", 4739)
    assert [str(n) for n in config.local_subnets] == ["192.168.1.0/24"]
    assert [str(a) for a in config.router_addresses] == ["192.168.1.1"]
    assert config.template_lifetime_seconds == 120.0
    assert adapter.start_calls == 1
    assert provider.calls == 1
    assert list(created[0]["devices"]()) == [_sample_device()]

    ipfix = result.ipfix
    assert ipfix is not None
    assert ipfix.status == "traffic_observed_exact"
    assert ipfix.configured is True
    assert ipfix.health.healthy is True
    assert ipfix.capabilities.per_device_traffic is True
    assert ipfix.capabilities.reliability_modes == [TrafficReliability.EXACT]
    assert [(s.device_id, s.direction, s.bytes, s.reliability) for s in ipfix.samples] == [
        (DEVICE_A, TrafficDirection.UPLOAD, 1234, TrafficReliability.EXACT)
    ]
    assert ipfix.samples[0].counter_scope.value == "device"
    assert ipfix.samples[0].coverage is TrafficCoverage.UNKNOWN
    assert ipfix.samples[0].confidence is Confidence.MEDIUM
    assert ipfix.inventory.device_count == 1
    assert ipfix.inventory.refreshed_this_pass is True
    assert "not proof that no devices exist" in ipfix.inventory.attribution_limitation
    assert [d.code for d in ipfix.diagnostics] == ["biflow_unsupported"]
    assert ipfix.diagnostics[0].template_id == 1024
    assert ipfix.diagnostics[0].exporter_address == "192.0.2.10"
    assert ipfix.ignored_flow_counts == {"lan_local": 2}

    # Interface-level SNMP measurements stay separate and keep their existing scope.
    assert result.traffic.measurement_scope.value == "interface"
    assert result.traffic.per_device_traffic is False
    assert result.capabilities.per_device_traffic is False
    assert result.interfaces[0].traffic is not None
    assert result.interfaces[0].delta is None

    payload = json.loads(result.model_dump_json())
    assert list(payload)[-2:] == ["ipfix", "complete"]
    assert payload["ipfix"]["samples"][0]["counter_scope"] == "device"
    assert payload["ipfix"]["samples"][0]["reliability"] == "exact"
    assert payload["ipfix"]["samples"][0]["coverage"] == "unknown"
    assert payload["ipfix"]["health"]["healthy"] is True
    assert payload["ipfix"]["inventory"]["device_count"] == 1
    assert result.complete is True
    await collector.stop()
    assert adapter.stop_calls == 1


@pytest.mark.parametrize(
    ("modes", "per_device", "expected_status"),
    [
        ([], False, "receiver_healthy_no_attributable_traffic"),
        ([TrafficReliability.UNKNOWN], True, "traffic_observed_unknown_reliability"),
        ([TrafficReliability.SAMPLED], True, "traffic_observed_sampled"),
        ([TrafficReliability.EXACT], True, "traffic_observed_exact"),
        (
            [TrafficReliability.EXACT, TrafficReliability.SAMPLED],
            True,
            "traffic_observed_mixed_reliability",
        ),
    ],
)
async def test_collector_ipfix_status_categories(modes, per_device, expected_status):
    adapter = FakeIpfixAdapter(capabilities=_capabilities(modes, per_device=per_device))
    provider = _InventoryProvider(_inventory_result([_sample_device()]))
    collector, _ = _make_collector(
        ipfix_settings_loader=lambda: _settings(), adapter=adapter, inventory_provider=provider
    )

    summary, errors = await collector.ipfix_status()

    assert summary is not None and errors == []
    assert summary.enabled is True
    assert summary.status == expected_status
    assert summary.capabilities.per_device_traffic is per_device
    assert provider.calls == 0  # status checks health, does not run expensive inventory refresh
    assert adapter.start_calls == 1
    await collector.stop()
    assert adapter.stop_calls == 1


async def test_collector_ipfix_unavailable_receiver_is_reported_honestly():
    adapter = FakeIpfixAdapter(capabilities=_capabilities([TrafficReliability.EXACT]))
    adapter._healthy = False
    collector, _ = _make_collector(ipfix_settings_loader=lambda: _settings(), adapter=adapter)

    summary, errors = await collector.ipfix_status()

    assert summary is not None
    assert summary.status == "receiver_unavailable"
    assert summary.health.healthy is False
    assert summary.capabilities.per_device_traffic is False  # healthy receiver alone is required
    assert [e.stage for e in errors] == ["ipfix"]
    await collector.stop()


async def test_collector_ipfix_start_is_idempotent_and_stop_is_clean(monkeypatch, resolve_varbind):
    _snmp_full(monkeypatch, resolve_varbind)
    clock = _Clock(T0, T0 + timedelta(seconds=1), T0 + timedelta(seconds=70))
    adapter = FakeIpfixAdapter(capabilities=_capabilities([TrafficReliability.EXACT]))
    provider = _InventoryProvider(_inventory_result([_sample_device()]))
    collector, _ = _make_collector(
        ipfix_settings_loader=lambda: _settings(inventory_refresh_seconds=60.0),
        adapter=adapter,
        inventory_provider=provider,
        clock=clock,
    )

    await collector.start()
    await collector.start()
    assert adapter.start_calls == 1  # idempotent: one receiver only

    await collector.collect()
    await collector.collect()
    assert adapter.start_calls == 1  # kept running across collection passes
    assert adapter.collect_calls == 2
    assert provider.calls == 1  # inventory cached within the refresh interval

    # Moving the clock past inventory_refresh_seconds triggers exactly one refresh.
    await collector.collect()
    assert provider.calls == 2

    await collector.stop()
    assert adapter.stop_calls == 1
    assert adapter.running is False
    await collector.stop()
    assert adapter.stop_calls == 1  # idempotent stop

    await collector.start()
    assert adapter.start_calls == 2  # can restart after clean stop
    await collector.stop()
    assert adapter.stop_calls == 2


async def test_collector_ipfix_receiver_port_conflict_and_startup_failure(
    monkeypatch, resolve_varbind
):
    _snmp_full(monkeypatch, resolve_varbind)
    # Hold a real UDP port open so the real IpfixUdpReceiver cannot bind it.
    blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    blocker.bind(("127.0.0.1", 0))
    port = blocker.getsockname()[1]
    try:
        provider = _InventoryProvider(_inventory_result([_sample_device()]))
        collector = Collector(
            gateway_detector=_gateway_info,
            settings_loader=lambda: settings(host=SNMP_HOST),
            clock=lambda: T0,
            ipfix_settings_loader=lambda: _settings(bind_port=port),
            inventory_provider=provider,
        )
        result = await collector.collect()
    finally:
        await collector.stop()
        blocker.close()

    assert result.ipfix is not None
    assert result.ipfix.status == "receiver_unavailable"
    assert result.ipfix.health.healthy is False
    start_errors = [e for e in result.errors if e.operation == "start_receiver"]
    assert len(start_errors) == 1
    assert start_errors[0].stage == "ipfix"
    assert start_errors[0].status == "receiver_unavailable"
    assert "cannot bind UDP receiver" in start_errors[0].detail
    assert str(port) in start_errors[0].detail
    assert result.complete is False
    # SNMP results are intact despite the IPFIX startup failure.
    assert result.snmp.available is True
    assert result.system is not None
    assert [item.index for item in result.interfaces] == [1, 2]
    assert result.interfaces[0].traffic is not None


async def test_collector_ipfix_explicit_start_failure_and_collect_error_preserve_snmp(
    monkeypatch, resolve_varbind
):
    _snmp_full(monkeypatch, resolve_varbind)
    failing_start = FakeIpfixAdapter(start_error=IpfixReceiverError("bind failed"))
    collector, _ = _make_collector(
        ipfix_settings_loader=lambda: _settings(), adapter=failing_start
    )
    result = await collector.collect()
    assert result.interfaces[0].traffic is not None
    assert result.ipfix.status == "receiver_unavailable"
    assert any(e.operation == "start_receiver" and "bind failed" in e.detail for e in result.errors)
    assert result.complete is False
    await collector.stop()
    assert failing_start.stop_calls == 1  # partial/failed start is still cleaned up

    _snmp_full(monkeypatch, resolve_varbind)
    failing_collect = FakeIpfixAdapter(
        capabilities=_capabilities([TrafficReliability.EXACT]), collect_error=RuntimeError("boom")
    )
    collector2, _ = _make_collector(
        ipfix_settings_loader=lambda: _settings(), adapter=failing_collect
    )
    result2 = await collector2.collect()
    assert result2.interfaces[0].traffic is not None
    assert result2.snmp.available is True
    assert result2.ipfix is not None and result2.ipfix.samples == []
    assert any(e.stage == "ipfix" and e.operation == "collect" and "boom" in e.detail for e in result2.errors)
    assert result2.complete is False
    await collector2.stop()


async def test_collector_ipfix_inventory_refresh_error_is_isolated_and_retried(
    monkeypatch, resolve_varbind
):
    _snmp_full(monkeypatch, resolve_varbind)
    adapter = FakeIpfixAdapter(capabilities=_capabilities(per_device=False))
    provider = _InventoryProvider(
        _inventory_result([_sample_device()]),
        _inventory_result(
            [],
            errors=[
                DeviceDiscoveryError(
                    stage="arp_cache",
                    operation="discover_arp_cache",
                    status="arp_cache_unavailable",
                    detail="arp failed",
                )
            ],
            truncated=True,
        ),
    )
    # First call raises, second succeeds, third is cached within interval.
    class FlakyProvider:
        def __init__(self):
            self.calls = 0

        async def __call__(self):
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("inventory unavailable")
            if self.calls == 2:
                return provider.results[1]
            return _inventory_result([_sample_device()])

    flaky = FlakyProvider()
    clock = _Clock(T0, T0 + timedelta(seconds=1), T0 + timedelta(seconds=2))
    collector, _ = _make_collector(
        ipfix_settings_loader=lambda: _settings(inventory_refresh_seconds=60.0),
        adapter=adapter,
        inventory_provider=flaky,
        clock=clock,
    )

    first = await collector.collect()
    assert first.interfaces[0].traffic is not None  # SNMP intact
    assert first.ipfix is not None
    assert first.ipfix.inventory.error is not None and "inventory unavailable" in first.ipfix.inventory.error
    assert first.ipfix.inventory.device_count == 0
    assert any(e.operation == "refresh_inventory" for e in first.errors)
    assert first.ipfix.inventory.refresh_due is True

    second = await collector.collect()
    assert flaky.calls == 2  # failed refresh was retried on the next pass
    assert second.ipfix.inventory.error is None
    assert second.ipfix.inventory.refreshed_this_pass is True
    assert second.ipfix.inventory.source_error_count == 1
    assert second.ipfix.inventory.truncated is True
    assert second.ipfix.inventory.refresh_due is False

    third = await collector.collect()
    assert flaky.calls == 2  # cached, no repeated expensive refresh
    assert third.ipfix.inventory.refreshed_this_pass is False
    await collector.stop()


async def test_collector_ipfix_poll_starts_once_and_stops_on_exhaustion_and_close(
    monkeypatch, resolve_varbind
):
    _snmp_full(monkeypatch, resolve_varbind)
    adapter = FakeIpfixAdapter(capabilities=_capabilities(per_device=False))
    collector, _ = _make_collector(ipfix_settings_loader=lambda: _settings(), adapter=adapter)
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    results = [r async for r in collector.poll(interval=2.5, iterations=2, sleep=fake_sleep)]
    assert len(results) == 2
    assert slept == [2.5]
    assert adapter.start_calls == 1
    assert adapter.collect_calls == 2
    assert adapter.stop_calls == 1

    # Closing the async generator early (e.g. Ctrl+C/cancellation) stops the receiver.
    adapter2 = FakeIpfixAdapter(capabilities=_capabilities(per_device=False))
    collector2, _ = _make_collector(ipfix_settings_loader=lambda: _settings(), adapter=adapter2)
    generator = collector2.poll(interval=5.0)
    first = await anext(generator)
    assert isinstance(first, CollectorResult)
    assert adapter2.start_calls == 1 and adapter2.stop_calls == 0
    await generator.aclose()
    assert adapter2.stop_calls == 1
    await collector2.stop()
    assert adapter2.stop_calls == 1


async def test_collector_ipfix_poll_stops_adapter_on_cancellation(monkeypatch, resolve_varbind):
    _snmp_full(monkeypatch, resolve_varbind)
    adapter = FakeIpfixAdapter(capabilities=_capabilities(per_device=False))
    collector, _ = _make_collector(ipfix_settings_loader=lambda: _settings(), adapter=adapter)

    async def cancelled_sleep(seconds: float) -> None:
        raise asyncio.CancelledError

    generator = collector.poll(interval=5.0, sleep=cancelled_sleep)
    await anext(generator)
    with pytest.raises(asyncio.CancelledError):
        await anext(generator)
    assert adapter.stop_calls == 1


async def test_collector_ipfix_settings_validation_error_is_a_config_error(
    monkeypatch, resolve_varbind
):
    _snmp_full(monkeypatch, resolve_varbind)
    provider = _InventoryProvider(_inventory_result([_sample_device()]))

    def bad_loader():
        return IpfixSettings(_env_file=None, enabled=True)

    collector = Collector(
        gateway_detector=_gateway_info,
        settings_loader=lambda: settings(host=SNMP_HOST),
        clock=lambda: T0,
        ipfix_settings_loader=bad_loader,
        inventory_provider=provider,
    )
    result = await collector.collect()

    assert result.interfaces[0].traffic is not None
    assert result.ipfix is not None
    assert result.ipfix.status == "configuration_error"
    assert result.ipfix.configured is False
    config_errors = [e for e in result.errors if e.stage == "config"]
    assert len(config_errors) == 1
    assert config_errors[0].operation == "load_ipfix_settings"
    assert "HOMENET_IPFIX_BIND_HOST" in config_errors[0].detail
    assert provider.calls == 0
    assert result.complete is False
    await collector.stop()


# --- synthetic-datagram integration with the real IpfixTrafficAdapter ------


def _real_adapter_factory(holder: list[IpfixTrafficAdapter]):
    def factory(config, devices):
        adapter = IpfixTrafficAdapter(
            config.model_copy(update={"bind_port": 0}), devices=devices, clock=lambda: T0
        )
        holder.append(adapter)
        return adapter

    return factory


def _flow_datagram(
    *,
    records,
    template_fields=FLOW_FIELDS,
    options_record: bytes | None = None,
    sequence_number: int = 0,
    export_time: int = b.DEFAULT_EXPORT_TIME,
) -> bytes:
    sets = [b.template_set(256, template_fields)]
    if options_record is not None:
        sets.append(
            b.options_template_set(300, SAMPLING_OPTIONS_FIELDS, scope_field_count=1)
        )
        sets.append(b.data_set(300, options_record))
    sets.append(b.data_set(256, *records))
    return b.message(*sets, sequence_number=sequence_number, export_time=export_time)


def _flow_record(octets: int = 1000, *, src="192.168.1.10", dst="203.0.113.20", extra=b""):
    return b.record(b.uint(octets, 8), b.ipv4(src), b.ipv4(dst), extra)


async def test_collector_with_real_ipfix_adapter_decodes_exact_synthetic_datagram(
    monkeypatch, resolve_varbind
):
    _snmp_full(monkeypatch, resolve_varbind)
    holder: list[IpfixTrafficAdapter] = []
    provider = _InventoryProvider(_inventory_result([_sample_device()]))
    collector, _ = _make_collector(
        ipfix_settings_loader=lambda: _settings(),
        factory=_real_adapter_factory(holder),
        inventory_provider=provider,
    )
    try:
        await collector.start()
        assert len(holder) == 1
        adapter = holder[0]
        assert adapter.receiver.running is True
        datagram = _flow_datagram(
            records=[_flow_record(1000)],
            options_record=b.record(
                b.uint(1, 4), b.uint(1, 4), b.uint(0, 4), b.uint(1, 2)
            ),  # 305=1, 306=0, 304=1 -> explicit unsampled evidence
        )
        fed = adapter.feed(datagram, address="192.0.2.10", port=4739, now=T0)
        assert fed.accepted is True and len(fed.records) == 1

        result = await collector.collect()

        assert result.ipfix is not None
        assert result.ipfix.status == "traffic_observed_exact"
        assert result.ipfix.capabilities.per_device_traffic is True
        assert result.ipfix.capabilities.reliability_modes == [TrafficReliability.EXACT]
        assert len(result.ipfix.samples) == 1
        sample = result.ipfix.samples[0]
        assert sample.device_id == DEVICE_A
        assert sample.direction is TrafficDirection.UPLOAD
        assert sample.bytes == 1000
        assert sample.reliability is TrafficReliability.EXACT
        assert sample.counter_scope.value == "device"
        assert sample.coverage is TrafficCoverage.UNKNOWN
        assert sample.confidence is Confidence.MEDIUM
        assert result.traffic.measurement_scope.value == "interface"
        assert result.interfaces[0].traffic is not None
        assert result.complete is True

        payload = json.loads(result.model_dump_json())
        assert payload["ipfix"]["samples"][0]["device_id"] == DEVICE_A
        assert payload["ipfix"]["samples"][0]["reliability"] == "exact"
        assert payload["ipfix"]["samples"][0]["coverage"] == "unknown"
        assert payload["traffic"]["measurement_scope"] == "interface"
    finally:
        await collector.stop()
    assert holder[0].receiver.running is False


async def test_collector_real_adapter_preserves_unknown_sampling_reliability(
    monkeypatch, resolve_varbind
):
    _snmp_full(monkeypatch, resolve_varbind)
    holder: list[IpfixTrafficAdapter] = []
    provider = _InventoryProvider(_inventory_result([_sample_device()]))
    collector, _ = _make_collector(
        ipfix_settings_loader=lambda: _settings(),
        factory=_real_adapter_factory(holder),
        inventory_provider=provider,
    )
    try:
        await collector.start()
        adapter = holder[0]
        # No sampling indicators and no options record: unknown, never exact.
        adapter.feed(
            _flow_datagram(records=[_flow_record(700)]),
            address="192.0.2.10",
            port=4739,
            now=T0,
        )
        result = await collector.collect()

        assert result.ipfix is not None
        assert result.ipfix.samples[0].reliability is TrafficReliability.UNKNOWN
        assert result.ipfix.status == "traffic_observed_unknown_reliability"
        assert result.ipfix.capabilities.reliability_modes == [TrafficReliability.UNKNOWN]
        payload = json.loads(result.model_dump_json())
        assert payload["ipfix"]["samples"][0]["reliability"] == "unknown"
    finally:
        await collector.stop()


async def test_collector_real_adapter_never_combines_sampled_and_exact_samples(
    monkeypatch, resolve_varbind
):
    _snmp_full(monkeypatch, resolve_varbind)
    holder: list[IpfixTrafficAdapter] = []
    provider = _InventoryProvider(_inventory_result([_sample_device()]))
    collector, _ = _make_collector(
        ipfix_settings_loader=lambda: _settings(),
        factory=_real_adapter_factory(holder),
        inventory_provider=provider,
    )
    try:
        await collector.start()
        adapter = holder[0]
        fields = [(1, 8), (8, 4), (12, 4), (34, 4)]  # octets, src, dst, samplingInterval(34)
        datagram = _flow_datagram(
            template_fields=fields,
            records=[
                _flow_record(1000, extra=b.uint(10, 4)),  # sampled
                _flow_record(1000, extra=b.uint(1, 4)),   # explicitly unsampled (exact)
            ],
        )
        adapter.feed(datagram, address="192.0.2.10", port=4739, now=T0)

        result = await collector.collect()

        assert result.ipfix is not None
        samples = result.ipfix.samples
        assert len(samples) == 2  # separate reliability buckets, never one 2000 B sample
        by_reliability = {s.reliability: s.bytes for s in samples}
        assert by_reliability == {
            TrafficReliability.SAMPLED: 1000,
            TrafficReliability.EXACT: 1000,
        }
        assert result.ipfix.status == "traffic_observed_mixed_reliability"
        assert set(result.ipfix.capabilities.reliability_modes) == {
            TrafficReliability.SAMPLED,
            TrafficReliability.EXACT,
        }
    finally:
        await collector.stop()


async def test_collector_real_adapter_with_empty_inventory_does_not_guess_attribution(
    monkeypatch, resolve_varbind
):
    _snmp_full(monkeypatch, resolve_varbind)
    holder: list[IpfixTrafficAdapter] = []
    provider = _InventoryProvider(_inventory_result([]))
    collector, _ = _make_collector(
        ipfix_settings_loader=lambda: _settings(),
        factory=_real_adapter_factory(holder),
        inventory_provider=provider,
    )
    try:
        await collector.start()
        adapter = holder[0]
        adapter.feed(
            _flow_datagram(records=[_flow_record(500)]),
            address="192.0.2.10",
            port=4739,
            now=T0,
        )
        result = await collector.collect()

        assert result.ipfix is not None
        assert result.ipfix.samples == []
        assert result.ipfix.status == "receiver_healthy_no_attributable_traffic"
        assert result.ipfix.capabilities.per_device_traffic is False
        assert result.ipfix.inventory.device_count == 0
        assert "not proof that no devices exist" in result.ipfix.inventory.attribution_limitation
        assert any(d.code == "attribution_unknown" for d in result.ipfix.diagnostics)
        assert result.ipfix.ignored_flow_counts == {}
        # No fabricated device id anywhere in JSON.
        dumped = result.model_dump_json()
        assert "192.168.1.10" not in dumped or '"samples":[]' in dumped
        assert '"device_id":"192.168.1.10"' not in dumped
    finally:
        await collector.stop()


async def test_collector_real_adapter_rejects_ambiguous_ip_attribution(
    monkeypatch, resolve_varbind
):
    _snmp_full(monkeypatch, resolve_varbind)
    first = _sample_device()
    second = first.model_copy(
        update={"device_id": "mac:a8:bb:cc:dd:ee:99", "mac_address": "a8:bb:cc:dd:ee:99"}
    )
    holder: list[IpfixTrafficAdapter] = []
    provider = _InventoryProvider(_inventory_result([first, second]))
    collector, _ = _make_collector(
        ipfix_settings_loader=lambda: _settings(),
        factory=_real_adapter_factory(holder),
        inventory_provider=provider,
    )
    try:
        await collector.start()
        adapter = holder[0]
        adapter.feed(
            _flow_datagram(records=[_flow_record(500)]),
            address="192.0.2.10",
            port=4739,
            now=T0,
        )
        result = await collector.collect()

        assert result.ipfix is not None
        assert result.ipfix.samples == []  # ambiguous IP is never assigned to a guessed device
        assert result.ipfix.status == "receiver_healthy_no_attributable_traffic"
        assert result.ipfix.inventory.device_count == 2
        assert any(d.code == "attribution_ambiguous" for d in result.ipfix.diagnostics)
    finally:
        await collector.stop()


# --- IPFIX exporter allowlist (Stage 4) ------------------------------------


async def test_adapter_allowed_exporters_rejects_unknown_source_before_parser():
    from ipaddress import IPv4Address

    from app.adapters.flow.ipfix_adapter import IpfixAdapterConfig

    config = IpfixAdapterConfig(
        bind_host="127.0.0.1",
        bind_port=4739,
        local_subnets=["192.168.1.0/24"],
        router_addresses=["192.168.1.1"],
        collection_interval_seconds=5.0,
        allowed_exporters=[IPv4Address("192.0.2.10")],
    )
    adapter = IpfixTrafficAdapter(config, devices=lambda: [_sample_device()], clock=lambda: T0)
    datagram = _flow_datagram(records=[_flow_record(1000)])

    allowed = adapter.feed(datagram, address="192.0.2.10", port=4739, now=T0)
    assert allowed.accepted is True and len(allowed.records) == 1
    assert adapter.parser.exporter_count == 1

    rejected = adapter.feed(
        _flow_datagram(records=[_flow_record(2000)], export_time=b.DEFAULT_EXPORT_TIME + 1),
        address="192.0.2.99",
        port=4739,
        now=T0,
    )
    assert rejected.accepted is False
    assert rejected.records == ()
    assert [d.code for d in rejected.diagnostics] == ["exporter_not_allowed"]
    assert "192.0.2.99" in rejected.diagnostics[0].detail
    assert "HOMENET_IPFIX_ALLOWED_EXPORTERS" in rejected.diagnostics[0].detail
    # Parser state was not mutated by the rejected exporter.
    assert adapter.parser.exporter_count == 1
    assert adapter.parser.diagnostics == []
    assert adapter.ignored_flow_counts["exporter_not_allowed"] == 1
    assert any(d.code == "exporter_not_allowed" for d in adapter.diagnostics)

    samples = await adapter.collect()
    assert [(s.bytes, s.direction) for s in samples] == [(1000, TrafficDirection.UPLOAD)]


async def test_adapter_empty_allowlist_preserves_existing_accept_any_source_behavior():
    from ipaddress import IPv4Address

    from app.adapters.flow.ipfix_adapter import IpfixAdapterConfig

    config = IpfixAdapterConfig(
        bind_host="127.0.0.1",
        bind_port=4739,
        local_subnets=["192.168.1.0/24"],
        router_addresses=[],
        collection_interval_seconds=5.0,
    )
    assert config.allowed_exporters == []
    adapter = IpfixTrafficAdapter(config, devices=lambda: [_sample_device()], clock=lambda: T0)
    result = adapter.feed(_flow_datagram(records=[_flow_record(300)]), address="203.0.113.55", port=5555, now=T0)
    assert result.accepted is True and len(result.records) == 1
    assert adapter.diagnostics == []


async def test_collector_passes_allowed_exporters_to_adapter_config(monkeypatch, resolve_varbind):
    from ipaddress import IPv4Address

    _snmp_full(monkeypatch, resolve_varbind)
    adapter = FakeIpfixAdapter(capabilities=_capabilities(per_device=False))
    collector, created = _make_collector(
        ipfix_settings_loader=lambda: _settings(
            allowed_exporters=[IPv4Address("192.0.2.10"), IPv4Address("192.0.2.11")]
        ),
        adapter=adapter,
    )
    result = await collector.collect()
    assert result.ipfix is not None
    assert [str(addr) for addr in created[0]["config"].allowed_exporters] == [
        "192.0.2.10",
        "192.0.2.11",
    ]
    assert [str(addr) for addr in result.ipfix.config.allowed_exporters] == [
        "192.0.2.10",
        "192.0.2.11",
    ]
    await collector.stop()

"""Tests for SnmpSettings configuration loading (no network)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.config import ENV_FILE, SnmpSettings

ENV_KEYS = [
    "HOMENET_SNMP_HOST",
    "HOMENET_SNMP_PORT",
    "HOMENET_SNMP_VERSION",
    "HOMENET_SNMP_COMMUNITY",
    "HOMENET_SNMP_TIMEOUT",
    "HOMENET_SNMP_RETRIES",
]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    """Isolate tests from the developer's shell and from a real backend/.env."""
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def _set_required(monkeypatch, **overrides):
    values = {"HOMENET_SNMP_HOST": "192.168.1.1", "HOMENET_SNMP_VERSION": "2c", "HOMENET_SNMP_COMMUNITY": "s3cret"}
    values.update(overrides)
    for key, value in values.items():
        monkeypatch.setenv(key, value)


def test_missing_required_settings_fail_validation():
    with pytest.raises(ValidationError) as exc_info:
        SnmpSettings(_env_file=None)

    missing = {err["loc"][0] for err in exc_info.value.errors() if err["type"] == "missing"}
    assert missing == {"host", "version", "community"}


def test_defaults_for_optional_settings(monkeypatch):
    _set_required(monkeypatch)

    settings = SnmpSettings(_env_file=None)

    assert settings.host == "192.168.1.1"
    assert settings.port == 161
    assert settings.version == "2c"
    assert settings.timeout == 2.0
    assert settings.retries == 1


def test_reads_all_environment_variables(monkeypatch):
    _set_required(
        monkeypatch,
        HOMENET_SNMP_PORT="1161",
        HOMENET_SNMP_VERSION="2C",
        HOMENET_SNMP_TIMEOUT="0.5",
        HOMENET_SNMP_RETRIES="3",
    )

    settings = SnmpSettings(_env_file=None)

    assert settings.port == 1161
    assert settings.version == "2c"
    assert settings.timeout == 0.5
    assert settings.retries == 3
    assert settings.community.get_secret_value() == "s3cret"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("1", "1"), ("v1", "1"), ("V1", "1"), ("2c", "2c"), ("v2c", "2c"), (" 2C ", "2c")],
)
def test_version_aliases_are_normalized(monkeypatch, raw, expected):
    _set_required(monkeypatch, HOMENET_SNMP_VERSION=raw)

    assert SnmpSettings(_env_file=None).version == expected


def test_unsupported_version_is_accepted_at_config_time(monkeypatch):
    # health_check() must be able to report this as unsupported_version, so the
    # configuration layer stores it instead of rejecting it.
    _set_required(monkeypatch, HOMENET_SNMP_VERSION="v3")

    assert SnmpSettings(_env_file=None).version == "3"


def test_host_is_stripped(monkeypatch):
    _set_required(monkeypatch, HOMENET_SNMP_HOST="  router.local  ")

    assert SnmpSettings(_env_file=None).host == "router.local"


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("HOMENET_SNMP_HOST", "   "),
        ("HOMENET_SNMP_COMMUNITY", ""),
        ("HOMENET_SNMP_PORT", "0"),
        ("HOMENET_SNMP_PORT", "70000"),
        ("HOMENET_SNMP_TIMEOUT", "0"),
        ("HOMENET_SNMP_RETRIES", "-1"),
        ("HOMENET_SNMP_RETRIES", "abc"),
    ],
)
def test_invalid_values_are_rejected(monkeypatch, key, value):
    _set_required(monkeypatch, **{key: value})

    with pytest.raises(ValidationError):
        SnmpSettings(_env_file=None)


def test_community_is_secret_in_repr_str_and_json(monkeypatch):
    _set_required(monkeypatch, HOMENET_SNMP_COMMUNITY="top-secret-community")

    settings = SnmpSettings(_env_file=None)

    assert "top-secret-community" not in repr(settings)
    assert "top-secret-community" not in str(settings)
    assert "top-secret-community" not in settings.model_dump_json()
    assert settings.community.get_secret_value() == "top-secret-community"


def test_loads_from_dotenv_file(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "HOMENET_SNMP_HOST=10.0.0.1\n"
        "HOMENET_SNMP_PORT=1610\n"
        "HOMENET_SNMP_VERSION=1\n"
        "HOMENET_SNMP_COMMUNITY=from-file\n"
        "HOMENET_SNMP_TIMEOUT=1.5\n"
        "HOMENET_SNMP_RETRIES=4\n",
        encoding="utf-8",
    )

    settings = SnmpSettings(_env_file=env_file)

    assert settings.host == "10.0.0.1"
    assert settings.port == 1610
    assert settings.version == "1"
    assert settings.community.get_secret_value() == "from-file"
    assert settings.timeout == 1.5
    assert settings.retries == 4


def test_environment_overrides_dotenv_file(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "HOMENET_SNMP_HOST=10.0.0.1\nHOMENET_SNMP_VERSION=2c\nHOMENET_SNMP_COMMUNITY=from-file\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("HOMENET_SNMP_HOST", "10.9.9.9")

    settings = SnmpSettings(_env_file=env_file)

    assert settings.host == "10.9.9.9"
    assert settings.community.get_secret_value() == "from-file"


def test_default_env_file_points_to_backend_dotenv():
    assert ENV_FILE.name == ".env"
    assert ENV_FILE.parent.name == "backend"
    assert ENV_FILE.parent.joinpath(".env.example").is_file()

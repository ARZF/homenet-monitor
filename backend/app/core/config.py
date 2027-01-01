"""Application settings, read from environment variables and a local .env file."""

from __future__ import annotations

import json
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Annotated, Any

from pydantic import AliasChoices, Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]
ENV_FILE = BACKEND_DIR / ".env"

# Shared default for the inventory snapshot refresh interval. The same interval is used by
# the API polling cycle (inventory persistence, independent of IPFIX) and by the Collector's
# IPFIX attribution, so the two never use different inventory staleness rules.
DEFAULT_INVENTORY_REFRESH_SECONDS = 300.0

# Accept common spellings; unknown versions are passed through so health_check can
# report them as unsupported instead of failing at config load time.
_VERSION_ALIASES = {"1": "1", "v1": "1", "2c": "2c", "v2c": "2c", "v2": "2c", "3": "3", "v3": "3"}


class SnmpSettings(BaseSettings):
    """SNMP connection settings (HOMENET_SNMP_* environment variables or backend/.env).

    ``community`` is a ``SecretStr`` so it never appears in reprs, logs or JSON dumps.
    """

    model_config = SettingsConfigDict(
        env_prefix="HOMENET_SNMP_",
        env_file=ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str
    port: int = Field(default=161, ge=1, le=65535)
    version: str
    community: SecretStr
    timeout: float = Field(default=2.0, gt=0, le=60)
    retries: int = Field(default=1, ge=0, le=10)

    @field_validator("version", mode="before")
    @classmethod
    def _normalize_version(cls, value: object) -> str:
        text = str(value).strip().lower()
        return _VERSION_ALIASES.get(text, text)

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        host = value.strip()
        if not host:
            raise ValueError("host must not be empty")
        return host

    @field_validator("community")
    @classmethod
    def _validate_community(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value():
            raise ValueError("community must not be empty")
        return value


def load_snmp_settings() -> SnmpSettings:
    """Load SNMP settings from HOMENET_SNMP_* environment variables or backend/.env.

    Raises pydantic.ValidationError when required settings are missing or invalid.
    """
    return SnmpSettings()


def config_error_detail(exc: ValidationError) -> str:
    """Describe configuration problems by environment variable name, never by value."""
    parts: list[str] = []
    for error in exc.errors():
        field = str(error["loc"][0]) if error.get("loc") else "settings"
        env_name = f"HOMENET_SNMP_{field.upper()}"
        message = str(error["msg"]).removeprefix("Value error, ")
        parts.append(f"{env_name}: {message}")
    return "invalid SNMP configuration: " + "; ".join(parts) if parts else "invalid SNMP configuration"


def _parse_env_list(value: Any) -> Any:
    """Accept JSON arrays or comma-separated strings for list settings from env/.env."""
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        if text.startswith("["):
            try:
                decoded = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError("must be a JSON array or a comma-separated list") from exc
            if not isinstance(decoded, list):
                raise ValueError("must be a JSON array or a comma-separated list")
            return decoded
        return [part.strip() for part in text.split(",") if part.strip()]
    return value


class IpfixSettings(BaseSettings):
    """IPFIX receiver settings (HOMENET_IPFIX_* environment variables or backend/.env).

    Disabled by default. ``bind_host``/``bind_port`` are the local UDP socket the
    receiver listens on; they are not the exporter/router address. The exporter address is
    never configured or inferred here: any exporter stream that can reach this socket is
    accepted and tracked as its own exporter. ``router_addresses`` excludes traffic from
    those LAN-side router addresses and is never inferred from the default gateway or the
    SNMP host. There are no credentials in this configuration.
    """

    model_config = SettingsConfigDict(
        env_prefix="HOMENET_IPFIX_",
        env_file=ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    enabled: bool = False
    bind_host: str | None = None
    bind_port: int | None = Field(default=None, ge=1, le=65535)
    local_subnets: Annotated[list[IPv4Network], NoDecode] = Field(default_factory=list)
    router_addresses: Annotated[list[IPv4Address], NoDecode] = Field(default_factory=list)
    allowed_exporters: Annotated[list[IPv4Address], NoDecode] = Field(default_factory=list)
    template_lifetime_seconds: float = Field(default=1800.0, gt=0)
    collection_interval_seconds: float = Field(default=30.0, gt=0)
    inventory_refresh_seconds: float = Field(default=300.0, gt=0)
    max_datagram_bytes: int = Field(default=65535, ge=16, le=65535)
    max_exporters: int = Field(default=256, ge=1)
    max_templates_per_exporter: int = Field(default=512, ge=1)
    duplicate_window: int = Field(default=64, ge=0)

    @field_validator("bind_host", mode="before")
    @classmethod
    def _normalize_bind_host(cls, value: Any) -> Any:
        if value is None:
            return None
        text = str(value).strip()
        return text or None

    @field_validator("bind_port", mode="before")
    @classmethod
    def _normalize_bind_port(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("local_subnets", "router_addresses", "allowed_exporters", mode="before")
    @classmethod
    def _parse_lists(cls, value: Any) -> Any:
        return _parse_env_list(value)

    @model_validator(mode="after")
    def _require_when_enabled(self) -> IpfixSettings:
        if not self.enabled:
            return self
        missing: list[str] = []
        if not self.bind_host:
            missing.append("HOMENET_IPFIX_BIND_HOST")
        if self.bind_port is None:
            missing.append("HOMENET_IPFIX_BIND_PORT")
        if not self.local_subnets:
            missing.append("HOMENET_IPFIX_LOCAL_SUBNETS")
        if missing:
            raise ValueError("enabled IPFIX requires " + ", ".join(missing))
        return self


def load_ipfix_settings() -> IpfixSettings:
    """Load IPFIX settings from HOMENET_IPFIX_* environment variables or backend/.env.

    Raises pydantic.ValidationError when provided settings are invalid or required
    settings are missing while IPFIX is enabled.
    """
    return IpfixSettings()


def load_inventory_settings() -> InventorySettings:
    """Load inventory snapshot settings from HOMENET_INVENTORY_* variables or backend/.env.

    Raises pydantic.ValidationError only when provided values are invalid; unset values
    keep the shared default (see ``InventorySettings``).
    """
    return InventorySettings()


def ipfix_config_error_detail(exc: ValidationError) -> str:
    """Describe IPFIX configuration problems by environment variable name, never by value."""
    parts: list[str] = []
    for error in exc.errors():
        message = str(error["msg"]).removeprefix("Value error, ")
        if error.get("loc"):
            field = str(error["loc"][0])
            parts.append(f"HOMENET_IPFIX_{field.upper()}: {message}")
        else:
            parts.append(message)
    return "invalid IPFIX configuration: " + "; ".join(parts) if parts else "invalid IPFIX configuration"


DEFAULT_DB_PATH = BACKEND_DIR / "data" / "homenet.db"


class InventorySettings(BaseSettings):
    """Inventory snapshot refresh settings (``HOMENET_INVENTORY_*`` variables or .env).

    Inventory collection (host ARP cache + optional router SNMP neighbour tables) is
    independent of IPFIX: it is refreshed whenever API polling is enabled, whether or not
    IPFIX is enabled. The interval is explicit and shared with the Collector's IPFIX
    attribution, so ARP reads and SNMP neighbour walks are not duplicated.

    ``HOMENET_IPFIX_INVENTORY_REFRESH_SECONDS`` is still accepted as a fallback so existing
    deployments that configured the shared inventory snapshot interval through the IPFIX
    prefix keep their configured value; ``HOMENET_INVENTORY_REFRESH_SECONDS`` takes
    precedence when both are set.
    """

    model_config = SettingsConfigDict(
        env_prefix="HOMENET_INVENTORY_",
        env_file=ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    refresh_seconds: float = Field(
        default=DEFAULT_INVENTORY_REFRESH_SECONDS,
        gt=0,
        validation_alias=AliasChoices(
            "refresh_seconds",
            "HOMENET_INVENTORY_REFRESH_SECONDS",
            "HOMENET_IPFIX_INVENTORY_REFRESH_SECONDS",
        ),
    )


class DatabaseSettings(BaseSettings):
    """Database settings (HOMENET_DB_URL environment variable or backend/.env)."""

    model_config = SettingsConfigDict(
        env_prefix="HOMENET_",
        env_file=ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    db_url: str = Field(default=f"sqlite:///{DEFAULT_DB_PATH.as_posix()}")

    @field_validator("db_url")
    @classmethod
    def _validate_db_url(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("db_url must not be empty")
        return text


def load_database_settings() -> DatabaseSettings:
    """Load database settings; the default SQLite path is independent of the CWD."""
    return DatabaseSettings()


class ApiSettings(BaseSettings):
    """API/polling settings (HOMENET_API_* environment variables or backend/.env)."""

    model_config = SettingsConfigDict(
        env_prefix="HOMENET_API_",
        env_file=ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    poll_enabled: bool = False
    poll_interval_seconds: float = Field(default=60.0, gt=0)


def load_api_settings() -> ApiSettings:
    return ApiSettings()

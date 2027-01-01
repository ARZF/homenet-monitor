"""Command-line interface: collector snapshots and device inventory as JSON.

Run from any directory:
    python backend/app/cli.py                       # collector, one-shot
    python backend/app/cli.py --interval 30         # collector, poll every 30 s (one JSON per line)
    python backend/app/cli.py devices               # device inventory, one-shot
    python -m app.cli collect --interval 30 --iterations 5        (from backend/)

"collect" (the default) prints gateway, SNMP, interface and traffic data; "devices" prints
the device inventory built from the host ARP cache and the router's SNMP neighbour tables.
SNMP settings come from HOMENET_SNMP_* environment variables or backend/.env.

Exit codes: 0 ok; 1 JSON printed but the collection had errors (for collect also when it
is incomplete); 2 usage or configuration error (message on stderr, nothing on stdout).
"devices" works without SNMP configuration: the SNMP sources are then reported as
not_configured and only the local ARP cache is used.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence
from contextlib import aclosing
from pathlib import Path

from pydantic import ValidationError
from pydantic_settings import SettingsError

if __package__ in (None, ""):
    # Executed as a script (python backend/app/cli.py): make the backend package root
    # importable regardless of the current working directory.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import ipfix_config_error_detail, load_ipfix_settings
from app.schemas.collector import (
    CollectorError,
    CollectorResult,
    IpfixCollectorSummary,
    IpfixConfigReport,
    IpfixConfigView,
)
from app.schemas.devices import DeviceInventoryResult
from app.services.collector import Collector, validate_poll_interval
from app.services.inventory import DeviceInventory

_COMMANDS = ("collect", "devices", "ipfix-config", "ipfix-status")
_IPFIX_CONFIG_NOTES = [
    "HOMENET_IPFIX_BIND_HOST and HOMENET_IPFIX_BIND_PORT are the local UDP socket on this host that receives IPFIX; they are not the exporter or router address.",
    "The exporter/router address is not configured or inferred: configure the exporter to send IPFIX v10 UDP to bind_host:bind_port; any reachable exporter stream is accepted as its own exporter.",
    "HOMENET_IPFIX_LOCAL_SUBNETS lists the LAN client IPv4 subnets used for upload/download classification; HOMENET_IPFIX_ROUTER_ADDRESSES lists explicit LAN router addresses excluded from client traffic (never inferred from SNMP or the default gateway).",
    "HOMENET_IPFIX_ENABLED defaults to false; the receiver is never started unless explicitly enabled and correctly configured.",
    "HOMENET_IPFIX_ALLOWED_EXPORTERS is an optional comma-separated IPv4 source allowlist for unauthenticated UDP; empty keeps the current accept-any-source behavior. It is a filter, not authentication.",
    "Reliability is exact only on explicit unsampled evidence, sampled when sampling is indicated, and unknown otherwise; coverage remains unknown unless a validated mechanism proves otherwise.",
]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="homenet-monitor",
        description=(
            "Collect gateway, SNMP system, interface and interface traffic data (collect), build "
            "a device inventory from the host ARP cache and the router's SNMP neighbour tables "
            "(devices), inspect IPFIX receiver configuration (ipfix-config), or check IPFIX "
            "receiver/adapter health (ipfix-status). SNMP settings come from HOMENET_SNMP_* "
            "environment variables or backend/.env; IPFIX settings come from HOMENET_IPFIX_*."
        ),
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=_COMMANDS,
        default="collect",
        help=(
            "collect (default): snapshot; devices: device inventory; ipfix-config: safe IPFIX "
            "configuration; ipfix-status: IPFIX receiver/adapter health"
        ),
    )
    parser.add_argument(
        "--interval",
        type=float,
        metavar="SECONDS",
        help="collect only: poll every SECONDS seconds and print one JSON object per line",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        metavar="N",
        help="collect only: stop after N collections (requires --interval)",
    )
    return parser


def _configuration_error(result: CollectorResult) -> str | None:
    details = [error.detail for error in result.errors if error.stage == "config"]
    return "; ".join(details) if details else None


async def _collect_once() -> CollectorResult:
    collector = Collector()
    try:
        return await collector.collect()
    finally:
        stop = getattr(collector, "stop", None)
        if stop is not None:
            await stop()


def _run_once() -> int:
    result = asyncio.run(_collect_once())
    config_error = _configuration_error(result)
    if config_error is not None:
        print(f"error: {config_error}", file=sys.stderr)
        return 2
    print(result.model_dump_json(indent=2))
    return 0 if result.complete else 1


async def _run_polling(interval: float, iterations: int | None) -> int:
    collector = Collector()
    last_complete = False
    try:
        async with aclosing(collector.poll(interval=interval, iterations=iterations)) as results:
            async for result in results:
                config_error = _configuration_error(result)
                if config_error is not None:
                    print(f"error: {config_error}", file=sys.stderr)
                    return 2
                print(result.model_dump_json())
                last_complete = result.complete
    finally:
        stop = getattr(collector, "stop", None)
        if stop is not None:
            await stop()
    return 0 if last_complete else 1


def _run_devices() -> int:
    result: DeviceInventoryResult = asyncio.run(DeviceInventory().collect())
    print(result.model_dump_json(indent=2))
    return 0 if not result.errors else 1


def _run_ipfix_config() -> int:
    try:
        settings = load_ipfix_settings()
    except (ValidationError, SettingsError) as exc:
        detail = (
            ipfix_config_error_detail(exc)
            if isinstance(exc, ValidationError)
            else f"invalid IPFIX configuration: {exc}"
        )
        print(f"error: {detail}", file=sys.stderr)
        return 2
    report = IpfixConfigReport(
        enabled=settings.enabled,
        configured=bool(settings.enabled),
        config=IpfixConfigView.from_settings(settings),
        notes=_IPFIX_CONFIG_NOTES,
    )
    print(report.model_dump_json(indent=2))
    return 0


async def _ipfix_status_payload() -> tuple[IpfixCollectorSummary | None, list[CollectorError]]:
    collector = Collector()
    try:
        return await collector.ipfix_status()
    finally:
        stop = getattr(collector, "stop", None)
        if stop is not None:
            await stop()


def _run_ipfix_status() -> int:
    summary, errors = asyncio.run(_ipfix_status_payload())
    config_error = next((error for error in errors if error.stage == "config"), None)
    if config_error is not None:
        print(f"error: {config_error.detail}", file=sys.stderr)
        return 2
    if summary is None:
        print("error: IPFIX status unavailable", file=sys.stderr)
        return 1
    print(summary.model_dump_json(indent=2))
    return 1 if summary.status == "receiver_unavailable" else 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "devices":
        if args.interval is not None or args.iterations is not None:
            print(
                "error: --interval and --iterations apply only to the collect command",
                file=sys.stderr,
            )
            return 2
        try:
            return _run_devices()
        except KeyboardInterrupt:
            return 130

    if args.command == "ipfix-config":
        if args.interval is not None or args.iterations is not None:
            print(
                "error: --interval and --iterations apply only to the collect command",
                file=sys.stderr,
            )
            return 2
        return _run_ipfix_config()

    if args.command == "ipfix-status":
        if args.interval is not None or args.iterations is not None:
            print(
                "error: --interval and --iterations apply only to the collect command",
                file=sys.stderr,
            )
            return 2
        try:
            return _run_ipfix_status()
        except KeyboardInterrupt:
            return 130

    if args.interval is None:
        if args.iterations is not None:
            print("error: --iterations requires --interval", file=sys.stderr)
            return 2
        try:
            return _run_once()
        except KeyboardInterrupt:
            return 130

    try:
        interval = validate_poll_interval(args.interval)
        if args.iterations is not None and args.iterations < 1:
            raise ValueError(f"iterations must be at least 1, got {args.iterations!r}")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        return asyncio.run(_run_polling(interval, args.iterations))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

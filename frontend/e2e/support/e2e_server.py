"""Test-only backend launcher for the Playwright E2E suite.

Uses the real FastAPI app (create_app) with a deterministic database and, when polling is
enabled, a stub inventory provider so no real ARP/SNMP/router/exporter is ever contacted.
This file is never imported by the production application.
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

SUPPORT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = Path(__file__).resolve().parents[3] / "backend"
sys.path.insert(0, str(BACKEND_DIR))
sys.path.insert(0, str(SUPPORT_DIR))

import seed_db  # noqa: E402
import uvicorn  # noqa: E402

from app.api.app import create_app  # noqa: E402
from app.db import create_db_engine  # noqa: E402
from app.schemas.devices import DeviceInventoryResult  # noqa: E402


def _clear_env() -> None:
    for key in list(os.environ):
        if key.startswith(("HOMENET_SNMP_", "HOMENET_IPFIX_", "HOMENET_INVENTORY_", "HOMENET_API_", "HOMENET_DB_")):
            os.environ.pop(key, None)


async def _empty_inventory() -> DeviceInventoryResult:
    return DeviceInventoryResult(collected_at=datetime.now(timezone.utc), devices=[])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8011)
    parser.add_argument("--db-url", required=True)
    parser.add_argument("--seed", choices=["full", "empty", "none"], default="full")
    parser.add_argument("--reset", action="store_true")
    parser.add_argument("--ipfix-port", type=int, default=None)
    parser.add_argument("--poll-enabled", action="store_true")
    parser.add_argument("--poll-interval", type=float, default=5.0)
    args = parser.parse_args()

    _clear_env()
    if args.reset and args.db_url.startswith("sqlite:///"):
        db_path = Path(args.db_url.removeprefix("sqlite:///"))
        db_path.parent.mkdir(parents=True, exist_ok=True)
        if db_path.exists():
            db_path.unlink()
    if args.seed == "full":
        seed_db.seed_full(args.db_url)
    elif args.seed == "empty":
        seed_db._alembic_upgrade(args.db_url)

    if args.ipfix_port is not None:
        os.environ["HOMENET_IPFIX_ENABLED"] = "true"
        os.environ["HOMENET_IPFIX_BIND_HOST"] = "127.0.0.1"
        os.environ["HOMENET_IPFIX_BIND_PORT"] = str(args.ipfix_port)
        os.environ["HOMENET_IPFIX_LOCAL_SUBNETS"] = "192.168.1.0/24"
        os.environ["HOMENET_IPFIX_ROUTER_ADDRESSES"] = "192.168.1.1"

    engine = create_db_engine(args.db_url)
    app = create_app(
        engine=engine,
        poll_enabled=args.poll_enabled,
        poll_interval_seconds=args.poll_interval,
        inventory_provider=_empty_inventory if args.poll_enabled else None,
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

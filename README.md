# HomeNet Monitor

Vendor-neutral home network monitoring backend (modular monolith).

- **Collector (`collect`)** reports the host default gateway, SNMP system/interface counters and
  calculated interface deltas, and optionally per-device traffic from an IPFIX receiver.
- **Device inventory (`devices`)** merges the host ARP cache, router SNMP neighbour tables and
  (future) DHCP providers into normalized devices.
- **Persistence + REST API**: SQLAlchemy 2.x + SQLite storage and FastAPI under `/api/v1`,
  with explicit Alembic migrations and optional background polling managed by FastAPI
  lifespan.
- **IPFIX commands** inspect safe IPFIX configuration (`ipfix-config`) and receiver/adapter
  health/capabilities (`ipfix-status`).

Nothing is persisted by the CLI collector (it prints JSON only). The API/persistence layer
stores collector runs, inventory, traffic samples and daily aggregates. Collector and
adapters are independent of SQLAlchemy; persistence lives in its own service/repository
layer.

## Requirements and installation

Python 3.11+ (developed/tested on Python 3.14.7). Runtime dependencies are declared in
`backend/pyproject.toml`: `pydantic-settings`, `pysnmp`, `SQLAlchemy>=2.0,<2.2`, `alembic`,
`fastapi`, `uvicorn`; development extras add `pytest`, `pytest-asyncio`, `httpx`.

```powershell
cd backend
..\.venv\Scripts\python -m pip install -e ".[dev]"
..\.venv\Scripts\python -m pytest -q
```

## Configuration

Configuration is loaded from `HOMENET_*` environment variables or `backend/.env` (copy
`backend/.env.example` to `backend/.env` and replace placeholder values). Never commit
`.env`. Secrets (SNMP community) are `SecretStr` and are never stored in the database,
API responses, CLI output or error messages.

### SNMP

| Variable | Default | Meaning |
|---|---|---|
| `HOMENET_SNMP_HOST` | required | Router/agent address targeted by SNMP; independent of the detected gateway |
| `HOMENET_SNMP_PORT` | `161` | SNMP UDP port |
| `HOMENET_SNMP_VERSION` | required | `1`, `2c` (aliases `v1`, `v2c`) or `3` |
| `HOMENET_SNMP_COMMUNITY` | required | Community string (SecretStr; never logged/serialized/stored) |
| `HOMENET_SNMP_TIMEOUT` | `2` | Seconds per request |
| `HOMENET_SNMP_RETRIES` | `1` | Retries per request |

### IPFIX

IPFIX collection is **disabled by default** and uses the `HOMENET_IPFIX_` prefix.

| Variable | Default | Meaning |
|---|---|---|
| `HOMENET_IPFIX_ENABLED` | `false` | Explicit opt-in; no receiver or socket when false (inventory refresh is independent of this flag) |
| `HOMENET_IPFIX_BIND_HOST` | required when enabled | **Local** address the UDP receiver binds to (e.g. `127.0.0.1` or a LAN address of this host); no implicit bind-all |
| `HOMENET_IPFIX_BIND_PORT` | required when enabled | **Local** UDP port (1–65535; IPFIX usually `4739`) |
| `HOMENET_IPFIX_LOCAL_SUBNETS` | required when enabled | LAN client IPv4 subnets, comma-separated or JSON array |
| `HOMENET_IPFIX_ROUTER_ADDRESSES` | `[]` | Explicit LAN-side router addresses whose flows are excluded; never inferred from SNMP or the default gateway |
| `HOMENET_IPFIX_ALLOWED_EXPORTERS` | `[]` | Optional comma-separated IPv4 source allowlist for received UDP datagrams; empty = accept any reachable source (see security note) |
| `HOMENET_IPFIX_TEMPLATE_LIFETIME_SECONDS` | `1800` | Template/sampling-options lifetime |
| `HOMENET_IPFIX_COLLECTION_INTERVAL_SECONDS` | `30` | Adapter aggregation cadence hint |
| `HOMENET_IPFIX_INVENTORY_REFRESH_SECONDS` | `300` | Legacy fallback for the shared inventory snapshot refresh interval; used only when `HOMENET_INVENTORY_REFRESH_SECONDS` is unset |
| `HOMENET_IPFIX_MAX_DATAGRAM_BYTES` | `65535` | Oversized UDP datagrams are dropped |
| `HOMENET_IPFIX_MAX_EXPORTERS` | `256` | Bounded exporter LRU |
| `HOMENET_IPFIX_MAX_TEMPLATES_PER_EXPORTER` | `512` | Bounded template LRU per exporter/Observation Domain |
| `HOMENET_IPFIX_DUPLICATE_WINDOW` | `64` | Exact duplicate datagram suppression window per exporter |

### Inventory

Inventory collection (host ARP cache + optional router SNMP neighbour tables) is independent
of IPFIX: it is refreshed whenever API polling is enabled, even with
`HOMENET_IPFIX_ENABLED=false`. The same shared snapshot is used by persistence and by IPFIX
attribution when IPFIX is enabled.

| Variable | Default | Meaning |
|---|---|---|
| `HOMENET_INVENTORY_REFRESH_SECONDS` | `300` | Shared inventory snapshot refresh interval (ARP cache + optional router neighbour tables). When unset, the legacy `HOMENET_IPFIX_INVENTORY_REFRESH_SECONDS` value is used, then `300` |

**Bind address vs exporter/router address:** `HOMENET_IPFIX_BIND_HOST`/`BIND_PORT` are the
local UDP socket on this machine that listens for exports. They are *not* the router or
exporter address. The exporter/router address is not configured and is never inferred from
the detected gateway or the SNMP host. Any reachable exporter stream is tracked separately
by `(source IP, source UDP port, Observation Domain ID)`; the exporter must be configured
separately to send IPFIX v10 UDP to `bind_host:bind_port`. `HOMENET_IPFIX_ALLOWED_EXPORTERS`
restricts accepted source IPs when non-empty; rejected datagrams are logged as the
`exporter_not_allowed` diagnostic and counted in `ignored_flow_counts` without touching
parser/template/sequence state. This is a source-address filter, **not authentication**.

### Database and API

| Variable | Default | Meaning |
|---|---|---|
| `HOMENET_DB_URL` | `sqlite:///<backend>/data/homenet.db` | SQLAlchemy URL. Default path is resolved relative to `backend/`, never the current working directory; relative SQLite URLs are also resolved under `backend/`. Parent directory is created on demand |
| `HOMENET_API_POLL_ENABLED` | `false` | Background collector polling in FastAPI lifespan; disabled by default |
| `HOMENET_API_POLL_INTERVAL_SECONDS` | `60` | Interval between background collection cycles when polling is enabled |

SQLite engine settings: `check_same_thread=False`, `journal_mode=WAL`, `busy_timeout=30000`,
`foreign_keys=ON`, `synchronous=NORMAL`. Timestamps are stored as UTC and returned
timezone-aware.

Example (placeholders only; copy to `backend/.env`):

```dotenv
HOMENET_SNMP_HOST=192.168.1.1
HOMENET_SNMP_PORT=161
HOMENET_SNMP_VERSION=2c
HOMENET_SNMP_COMMUNITY=change-me

HOMENET_IPFIX_ENABLED=true
HOMENET_IPFIX_BIND_HOST=127.0.0.1
HOMENET_IPFIX_BIND_PORT=4739
HOMENET_IPFIX_LOCAL_SUBNETS=192.168.1.0/24
HOMENET_IPFIX_ROUTER_ADDRESSES=192.168.1.1
HOMENET_IPFIX_ALLOWED_EXPORTERS=192.168.1.1
HOMENET_IPFIX_TEMPLATE_LIFETIME_SECONDS=1800
HOMENET_INVENTORY_REFRESH_SECONDS=300

HOMENET_DB_URL=sqlite:///data/homenet.db
HOMENET_API_POLL_ENABLED=false
HOMENET_API_POLL_INTERVAL_SECONDS=60
```

## Database and migrations

Database: SQLite (MVP) with tables `devices`, `device_ip_history`, `interfaces`,
`traffic_samples`, `daily_usage`, `collection_runs`, `adapter_status`.

- Devices are identified by MAC-derived `device_id`; IP addresses are attributes/history,
  never the device identity.
- `device_ip_history` stores independent ownership periods (`first_seen`, `last_seen`,
  optional `ended_at`); there is no unique constraint on `(device_id, ip_address, source)`.
  An IP change closes the old period and opens a new one; if the same device receives the
  same IP again, a new period is created. Ambiguous snapshots (same IP claimed by multiple
  MACs) and devices absent from a snapshot conservatively leave existing periods untouched.
  Historical attribution is never inferred from the current owner of an IP.
- `interfaces` are uniquely scoped by `(agent_key, interface_index)` (ifIndex is unique per
  SNMP agent, not globally).
- `traffic_samples` enforces scope/entity/direction consistency (`device` ↔ upload/download
  with `device_id`; `interface` ↔ in/out with `interface_id`) and keeps `exact`/`sampled`/
  `unknown` separate. Only valid interface deltas (`normal`/`wrapped`) become samples;
  reset/ambiguous/insufficient deltas and raw cumulative counters are never stored as delta
  traffic (their status is preserved in collection-run metadata).
- `daily_usage` is an aggregation separate per UTC date, scope, entity, direction, source and
  reliability; it is rebuilt from stored traffic samples for affected dates in the same
  transaction and is safe to reconstruct/repeat.

Migrations are explicit via Alembic (the API never runs migrations automatically):

```powershell
cd backend
# default or HOMENET_DB_URL target:
..\.venv\Scripts\alembic.exe upgrade head
# optional: create a new autogenerated migration
..\.venv\Scripts\alembic.exe revision --autogenerate -m "describe change"
```

If the schema is not migrated, API data endpoints return `503 {"detail": "database
unavailable"}` (sanitized; no SQL/connection string) and `/api/v1/status` reports
`database.status="error"` with the database path.

## Persistence and idempotency

`PersistenceService.save_collector_result(result, snapshot, started_at=..., finished_at=...,
trigger=...)` saves one collection pass in a single transaction (devices → IP history →
interfaces → collection run → traffic samples → rebuild daily usage → adapters → commit);
any error rolls everything back leaving previous data intact.

- `collection_runs.run_key = SHA-256(collected_at UTC + canonical normalized CollectorResult
  JSON)`. Saving the same result again returns the existing run with `created=False` and
  writes nothing (no duplicate samples/run/daily usage).
- `traffic_samples.ingest_key = SHA-256(run_key + ordinal + canonical sample fields)` with a
  unique constraint and `INSERT ... ON CONFLICT(ingest_key) DO NOTHING`. Only replay of the
  same run is deduplicated; two distinct runs with identical timestamps/bytes remain
  separate rows (no blind dedupe by timestamp/bytes).
- IPFIX samples referencing a device not present in the inventory snapshot/device table are
  skipped, never fabricated; skips are recorded in collection-run `errors` and
  `metadata.skipped_samples`.
- `adapter_status` stores SNMP/IPFIX configured/enabled/healthy/status/capabilities/safe
  config/last error/timestamps. No SNMP community or other secret is stored.

## Frontend

The React + TypeScript frontend lives in `frontend/` (Vite, Tailwind CSS v4, React Router,
Recharts). It talks only to the existing `/api/v1` endpoints and never fabricates data.

```powershell
cd frontend
npm ci             # clean install from package-lock.json
npm run dev        # http://127.0.0.1:5173 — proxies /api to http://127.0.0.1:8000
npm run typecheck  # tsc --noEmit
npm test           # vitest (formatting, API client, IPFIX state mapping, charts, badges, refresh hook)
npm run build      # production build into frontend/dist
npm run test:e2e   # production build + Playwright E2E (26 tests)
npm run test:e2e:report  # open the last Playwright HTML report
```

Playwright E2E requirements:

- Node 20+ and a Chromium-based browser. The default is the system Google Chrome
  (`channel: "chrome"`). Override with `HOMENET_E2E_BROWSER_CHANNEL=msedge` (or
  `HOMENET_E2E_BROWSER_CHANNEL=chromium` after `npx playwright install chromium`).
- The suite starts its own test-only backend (`e2e/support/e2e_server.py`, seeded via
  `e2e/support/seed_db.py` into gitignored `frontend/e2e/.tmp/`) on port 8011 and a Vite
  preview server on 4173. Alternate backend processes on 8012–8016 exercise live IPFIX
  states, empty databases and an unavailable database. No real router, SNMP agent or
  exporter is ever contacted; the main test database has IPFIX and polling disabled.

Data refresh is explicit: the UI does not poll. Each page loads on mount and when its
filters change, and reloads only on the page's reload button or the command palette's
"Reload current page data" action. Every page shows when data was last loaded and states
"Collected periodically — not a live stream." A new request aborts any in-flight one so a
slow stale response cannot overwrite newer data; failed refreshes show an error state and
"Last refresh failed". There are no WebSockets.

Run the backend first (`uvicorn app.api.app:app --host 127.0.0.1 --port 8000` from
`backend/` with `alembic upgrade head` applied). The dev server proxies `/api` to
`http://127.0.0.1:8000`; for a production deployment serve `frontend/dist` as static files
behind the same origin as the API (or set `VITE_API_BASE` to an absolute `/api/v1` URL at
build time).

Pages:

| Route | Purpose |
|---|---|
| `/` | Dashboard: network overview, live SNMP/IPFIX capability summary, discovered devices, separate device-scope and interface-scope charts, recent samples |
| `/devices` | Device inventory with IP/MAC/hostname filters and pagination |
| `/devices/:id` | Device identity, metadata, IP ownership history, device-scope traffic (IPFIX) with reliability/coverage |
| `/interfaces` | SNMP interfaces, interface detail and interface-scope samples (rates only when sample metadata records elapsed seconds) |
| `/traffic` | Historical summary charts and raw samples with time-range presets, custom range and filters; scopes are charted separately |
| `/adapters` | Live IPFIX runtime status (all required states), safe configuration, capabilities, diagnostics, inventory limitation, persisted adapter snapshots, SNMP persisted status |

Design system: Hallmark (`modern-minimal` genre, `Cobalt` theme, `Workbench` macrostructure,
`N1b` bordered nav with a working ⌘K command palette, `Ft2` inline footer). Tokens live in
`frontend/tokens.css` (OKLCH palette, Space Grotesk + Inter + JetBrains Mono, 4 pt spacing
scale, named easings). Data-integrity rules are enforced in the UI: interface traffic and
device traffic are never combined, missing measurements are shown as empty states or `—`
(never zero), reliability (`exact`/`sampled`/`unknown`) and coverage (`complete`/`partial`/
`unknown`) are always labelled, ambiguous IPs are flagged and never assigned, online status
is always `unknown`, and persisted adapter status is separated from live IPFIX runtime state.

## Running the CLI

```powershell
# One-shot collector snapshot (gateway + SNMP + interfaces/deltas + optional IPFIX)
python backend/app/cli.py
python backend/app/cli.py collect

# Continuous collection: one JSON object per line every 30 s; stop cleanly with Ctrl+C
python backend/app/cli.py --interval 30
python backend/app/cli.py collect --interval 30 --iterations 5

# Device inventory (ARP + SNMP neighbours + future DHCP providers)
python backend/app/cli.py devices

# Inspect safe IPFIX configuration (no secrets)
python backend/app/cli.py ipfix-config

# Check IPFIX receiver/adapter health and capabilities (binds/checks, then closes socket)
python backend/app/cli.py ipfix-status

# From backend/
python -m app.cli ipfix-status
```

Exit codes: `0` ok/healthy; `1` JSON printed but collection/status incomplete or receiver
unavailable; `2` usage/configuration error (message on stderr, no stdout); `130` Ctrl+C.
`--interval`/`--iterations` apply only to `collect`.

## Running the API

```powershell
cd backend
..\.venv\Scripts\python -m uvicorn app.api.app:app --host 127.0.0.1 --port 8000
# interactive docs: http://127.0.0.1:8000/docs
```

- Importing `app.api.app` opens no sockets and no database connections.
- FastAPI lifespan creates the engine/session factory, and **only when
  `HOMENET_API_POLL_ENABLED=true`** creates and starts one Collector (IPFIX receiver starts
  only if `HOMENET_IPFIX_ENABLED=true` and config is valid) and runs the polling background
  task. Every cycle refreshes the shared inventory snapshot on its own interval
  (`HOMENET_INVENTORY_REFRESH_SECONDS`), independently of IPFIX and before collection, then
  calls `Collector.collect()` and saves via `PersistenceService`. Inventory is never
  refreshed more than once per polling cycle, and Collector (IPFIX attribution) and
  persistence use the same snapshot. A collection, inventory or persistence error is
  recorded in `/status` (`polling.last_error`, `last_persistence_error`) and does not kill
  the task or the API; IPFIX startup errors never stop the API.
- With polling disabled (default), no Collector or IPFIX receiver is started automatically.
- Shutdown cancels and awaits the polling task, stops the Collector/IPFIX receiver, and
  disposes the engine; cleanup is idempotent. There is no manual-collection endpoint.
- The API does not run migration automatically; run `alembic upgrade head` first.

## REST API (`/api/v1`)

Timestamps are ISO-8601 UTC and timezone-aware. Pagination: `limit` (default 50, max 500),
`offset` (default 0); responses are `{items, total, limit, offset}`. Errors: `404` not found,
`422` validation/timezone errors, `503 {"detail":"database unavailable"}` (no secrets/SQL).

| Method & path | Purpose |
|---|---|
| `GET /status` | App status (`ok`/`degraded`), database status + path, polling state, last collection run, adapter statuses, last persistence error |
| `GET /devices` | Paginated devices; filters `ip_address`, `mac_address`, `hostname` |
| `GET /devices/{device_id}` | Device detail with current IPs and full IP ownership history periods |
| `GET /interfaces` | Paginated interfaces; filters `agent_key`, `interface_index` |
| `GET /interfaces/{interface_id}` | Interface detail by database id |
| `GET /traffic/history` | Paginated raw traffic samples; filters `from`, `to` (timezone-aware ISO-8601; default last 24h UTC; naive rejected; `from > to` → 422), `device_id`, `interface_id`, `measurement_scope`, `source`, `direction`, `reliability` |
| `GET /traffic/summary` | Aggregated buckets for the same filters; `interval=hour\|day`. Buckets always split by scope, entity, direction, source and reliability; never summed together across scopes/reliabilities |
| `GET /adapters` | Persisted SNMP/IPFIX adapter rows from the last collection pass (`status_source="persisted"`, `last_checked_at`); historical, not live runtime state |
| `GET /adapters/ipfix/status` | Live IPFIX status from the current configuration and running receiver: `status` (`disabled`, `configuration_error`, `configured_not_started`, `receiver_unavailable`, `listening_no_traffic`, `traffic_observed`, `unknown`), `config_state`, `runtime_state`, `traffic_observed`, capabilities, safe config, diagnostics, inventory limitation; persisted data is only in `last_persisted` |

`GET /api/v1/adapters/ipfix/status` never starts the receiver: with API polling disabled it
reports `disabled` (IPFIX disabled in configuration) or `configured_not_started` (IPFIX
enabled in configuration, receiver not started). A status persisted by a previous
application run is never reported as `status`; it is returned only as historical
`last_persisted` data (with `last_checked_at`, `last_success_at`, `last_error`,
`diagnostics` and the collection run reference).

### Examples

```powershell
curl http://127.0.0.1:8000/api/v1/status
curl "http://127.0.0.1:8000/api/v1/devices?limit=50&offset=0"
curl "http://127.0.0.1:8000/api/v1/traffic/history?measurement_scope=device&reliability=exact&from=2026-01-01T00:00:00Z&to=2026-01-02T00:00:00Z"
curl "http://127.0.0.1:8000/api/v1/traffic/summary?measurement_scope=interface&interval=day&from=2026-01-01T00:00:00Z&to=2026-01-01T23:59:59Z"
curl http://127.0.0.1:8000/api/v1/adapters/ipfix/status
```

`GET /api/v1/status` (sample shape):

```json
{
  "status": "ok",
  "database": { "status": "ok", "path": "D:/code/homenet-monitor/backend/data/homenet.db", "detail": null },
  "polling": {
    "enabled": false,
    "running": false,
    "interval_seconds": 60.0,
    "last_attempt_at": null,
    "last_success_at": null,
    "last_error": null
  },
  "last_collection_run": {
    "id": 1,
    "started_at": "2026-01-01T12:00:00Z",
    "finished_at": "2026-01-01T12:00:02Z",
    "status": "success",
    "complete": true,
    "snmp_status": "ok",
    "ipfix_status": "traffic_observed_exact",
    "trigger": "api_poll",
    "warnings": [],
    "errors": []
  },
  "adapters": [
    {
      "adapter_name": "ipfix-flow-receiver",
      "source": "ipfix",
      "enabled": true,
      "configured": true,
      "healthy": true,
      "status": "traffic_observed_exact",
      "capabilities": { "per_device_traffic": true, "reliability_modes": ["exact"] },
      "config": { "bind_host": "127.0.0.1", "bind_port": 4739, "local_subnets": ["192.168.1.0/24"] },
      "last_error": null,
      "last_checked_at": "2026-01-01T12:00:02Z",
      "last_success_at": "2026-01-01T12:00:02Z",
      "status_source": "persisted"
    }
  ],
  "last_persistence_error": null
}
```

The `adapters` list in `/api/v1/status` (and `GET /api/v1/adapters`) is the last persisted
adapter snapshot (`status_source="persisted"`). It can come from a previous application run;
the live IPFIX state is only at `GET /api/v1/adapters/ipfix/status`.

`GET /api/v1/traffic/history` (sample item):

```json
{
  "items": [
    {
      "id": 1,
      "timestamp": "2026-01-01T12:00:00Z",
      "measurement_scope": "device",
      "device_id": "mac:a8:bb:cc:dd:ee:01",
      "interface_id": null,
      "source": "ipfix",
      "direction": "upload",
      "bytes": 1000,
      "reliability": "exact",
      "confidence": "medium",
      "coverage": "unknown",
      "attribution_basis": "pre_nat_lan_flow",
      "adapter": "ipfix-flow-receiver",
      "metadata": { "source": "ipfix" },
      "collection_run_id": 1
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

`GET /api/v1/traffic/summary?interval=day` (sample bucket):

```json
{
  "from": "2026-01-01T00:00:00Z",
  "to": "2026-01-02T00:00:00Z",
  "interval": "day",
  "buckets": [
    {
      "bucket_start": "2026-01-01T00:00:00Z",
      "bucket_end": "2026-01-02T00:00:00Z",
      "measurement_scope": "device",
      "device_id": "mac:a8:bb:cc:dd:ee:01",
      "interface_id": null,
      "direction": "upload",
      "source": "ipfix",
      "reliability": "exact",
      "total_bytes": 500
    }
  ]
}
```

`GET /api/v1/adapters/ipfix/status` includes live `diagnostics` (e.g. `exporter_not_allowed`,
`biflow_unsupported`, `missing_template`, `expired_template`, `attribution_unknown`,
`attribution_ambiguous`) and `inventory.attribution_limitation` explaining snapshot-based
attribution. Persisted diagnostics from the last collection run are returned separately
under `last_persisted.diagnostics`.

## Interpreting data (non-negotiable rules)

- **Interface vs device:** SNMP `interfaces`/`traffic`/`capabilities` in CLI output are
  interface-level (`measurement_scope="interface"`, source `IF-MIB`); they are never divided
  among devices. IPFIX samples are `measurement_scope="device"`, `counter_scope="device"`,
  source `ipfix`. API summaries/history keep scopes separate and never add interface bytes
  to device bytes. Interface directions are `in`/`out`; device directions are
  `upload`/`download`; they are never converted into each other.
- **Reliability:** `exact` means counters were explicitly known not to be sampled (e.g.
  PSAMP selectorAlgorithm 1, samplingPacketInterval >= 1, samplingPacketSpace 0). It does
  **not** mean ISP-billed usage, loss-free observation or complete network coverage.
  `sampled` is a sampled estimate; `unknown` is used when sampling information is absent
  (absence is never proof of unsampled export). Samples of different reliabilities remain
  separate rows and separate summary buckets and are never combined.
- **Coverage:** `coverage` is `unknown`; completeness is never claimed.
- **Complete:** `complete` on a collection run only reports whether that collection pass
  succeeded (gateway, SNMP and no errors/truncation); it is not network coverage.
- **Attribution:** IPFIX attribution uses the current inventory snapshot (ARP cache of
  recently observed local neighbours + optional router neighbour tables). IP-based
  attribution has `medium` confidence and can misattribute if DHCP changes ownership between
  inventory refreshes. Ambiguous/unknown flows are never assigned to a guessed device, no
  devices are fabricated from IPFIX, and an empty inventory is **not** proof that no devices
  exist. `ipfix.inventory` reports snapshot timing, truncation/errors and this limitation.
- **IPFIX disabled:** the live status is `status="disabled"` with
  `enabled/configured/healthy=false`; a healthy UDP receiver alone never advertises
  per-device traffic availability. Inventory collection and persistence do not depend on
  IPFIX being enabled.
- **Live IPFIX states:** `disabled` (disabled in configuration), `configured_not_started`
  (enabled in configuration, receiver not started, e.g. API polling disabled),
  `receiver_unavailable` (receiver expected to run but failed/unhealthy),
  `listening_no_traffic` (listening, no valid and processable Flow Record yet) and
  `traffic_observed` (at least one valid and processable Flow Record received), plus
  `configuration_error` and `unknown` when the state cannot be determined. Per-collection-run
  statuses (e.g. `traffic_observed_exact`) remain in collection runs and persisted history.

## Configuring an exporter

HomeNet Monitor supports **IPFIX version 10 over UDP**, unidirectional Flow Records with
IPv4 endpoints and delta counters. Configure the exporter to send IPFIX v10 UDP to
`bind_host:bind_port` with original LAN-side client IPs visible **before NAT**. Do not use
biflow export (RFC 5103 reverse PEN 29305 is rejected with `biflow_unsupported`) and enable
sampling only if you want `sampled` reliability.

Example with softflowd on a Linux/OpenWrt gateway (placeholder values; example only):

```sh
softflowd -v 10 -i br-lan -n 192.168.1.50:4739 -A sec \
  -t udp=60s -t tcp=3600s -t general=600s -t expint=10s
# Do not pass -b (biflow) for unidirectional export.
```

What a real exporter must provide: IPFIX v10 UDP; templates before Data Sets; LAN IPv4
source/destination address; `octetDeltaCount` (1) preferred over cumulative
`octetTotalCount` (85); unidirectional flow records; sampling indicators in flow records or
Options Data Records if sampling is enabled.

The WSL2 Softflowd lab used during development validates the receiver/parser/adapter against
Softflowd 1.1.0 only. **It does not establish compatibility with the TP-Link TD-W9950 V1 or
prove that any specific home router can export IPFIX or that the home network is fully
observable.**

## Security notes for the IPFIX receiver

- UDP IPFIX is unauthenticated and unencrypted. Anyone who can reach the bound UDP socket
  can send datagrams unless `HOMENET_IPFIX_ALLOWED_EXPORTERS` is set; the allowlist is a
  source-IP filter, not authentication, and source IP spoofing on UDP is not prevented.
  Empty allowlist preserves the previous accept-any-source behavior; set the allowlist to
  the exporter's address(es) in real deployments. Never derive it automatically from the
  gateway/SNMP host.
- The receiver binds only the explicitly configured `bind_host:bind_port` (no implicit
  all-interface default). Binding to a LAN address on Windows requires an inbound firewall
  rule for that UDP port; this project does not change firewall rules.
- Parser/template/sequence state is isolated per exporter/ODID; rejected datagrams from
  unlisted sources never mutate parser state. Templates/sequence behavior follows the
  validated rules in `backend/app/adapters/flow/ipfix.py`.

## Troubleshooting

- **`missing_template` / `expired_template`:** Data Set without a known template, template
  lifetime expired, or withdrawn. Check exporter template refresh against
  `HOMENET_IPFIX_TEMPLATE_LIFETIME_SECONDS`.
- **`biflow_unsupported`:** RFC 5103 reverse IEs (PEN 29305) present; disable biflow mode.
- **`exporter_not_allowed`:** source IP is not in `HOMENET_IPFIX_ALLOWED_EXPORTERS`; fix the
  allowlist or exporter source address.
- **Sampling shows `unknown` instead of `exact`:** exporter sends no explicit unsampled
  evidence; unknown is the safe default.
- **No samples / `receiver_healthy_no_attributable_traffic`:** check exporter target
  `bind_host:bind_port`, pre-NAT LAN IPs in `HOMENET_IPFIX_LOCAL_SUBNETS`, and inventory
  (`python backend/app/cli.py devices`); inspect `ipfix.diagnostics` and
  `ipfix.ignored_flow_counts`. Empty inventory is not evidence no devices exist.
- **API returns 503 / status database error:** run `alembic upgrade head` from `backend/`,
  check `HOMENET_DB_URL` and file permissions; error responses are intentionally sanitized.
- **API polling not running:** `HOMENET_API_POLL_ENABLED` defaults to false; set it true
  and check `/api/v1/status` `polling.last_error` / `polling.enabled`. Collector/IPFIX config
  errors appear in adapter statuses and collection-run errors.
- **CLI collect exits 2:** fix named `HOMENET_*` variable; `ipfix-config`/`ipfix-status`
  show safe config/state.

## Known limitations / out of scope

- Not yet implemented: authentication/users, device access control, rate/size
  limiting, NetFlow v9, sFlow, PostgreSQL, Docker deployment, anomaly detection/analytics.
- IPFIX is IPv4 v10 only; biflow rejected; sampling decoding limited to the six documented
  IEs; coverage is always unknown.
- Persistence/dedup is scoped to CollectorResult replay; a re-collected identical IPFIX
  flow in a genuinely new run is not identifiable without exporter flow IDs and may count
  again (UDP/repeated exports are not repaired).
- Inventory is snapshot-based; ARP cache sees recently observed local neighbours only; IP
  attribution confidence is medium and history is not used to re-assign old traffic.
- Softflowd WSL validation is synthetic/lab evidence only; no real-router compatibility is
  claimed and real home-network coverage is unverified.
- Frontend: the live IPFIX state reference shows the five required states; states other than
  `disabled`/`configured_not_started`/`listening_no_traffic`/`traffic_observed` are mapped
  through the same vocabulary (`configuration_error`, `unknown`). The frontend is served
  separately from the API in development (Vite proxy) and assumes same-origin in production.
  No dark mode; no authentication UI (the API has no auth).

## Development

```powershell
# repository root
.\.venv\Scripts\python -m pytest -q
# or from backend/
cd backend
..\.venv\Scripts\python -m pytest -q
# frontend/backend API contract check only (OpenAPI + real response key sets)
..\.venv\Scripts\python -m pytest tests\test_frontend_contract.py -q
```

All tests use temporary databases and synthetic data/datagrams; they do not depend on a real
router/modem, external exporter or internet.

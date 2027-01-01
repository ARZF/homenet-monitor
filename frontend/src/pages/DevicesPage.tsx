import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { useApi, useDebouncedValue, useDocumentTitle } from "../api/hooks";
import type { DeviceRead, Page } from "../api/types";
import { StatusChip } from "../components/Badges";
import { EmptyState, ErrorState, Freshness, LoadingState, PageHead } from "../components/DataState";
import { Pagination } from "../components/Pagination";
import { formatDate, formatDateTime } from "../lib/format";

const PAGE_SIZE = 25;

function confidenceTone(confidence: string | null): "ok" | "warn" | "danger" | "unknown" {
  if (confidence === "high") return "ok";
  if (confidence === "medium") return "warn";
  if (confidence === "low") return "danger";
  return "unknown";
}

function DeviceFlags({ device }: { device: DeviceRead }) {
  return (
    <span className="flex flex-wrap items-center gap-2">
      {device.metadata.ambiguous === true ? <StatusChip tone="warn">Ambiguous IP</StatusChip> : null}
      {device.mac_locally_administered ? <StatusChip tone="unknown">Randomized MAC</StatusChip> : null}
      <StatusChip tone="unknown">Online unknown</StatusChip>
    </span>
  );
}

export function DevicesPage() {
  useDocumentTitle("Devices");
  const [searchParams, setSearchParams] = useSearchParams();
  const [ip, setIp] = useState(searchParams.get("ip") ?? "");
  const [mac, setMac] = useState(searchParams.get("mac") ?? "");
  const [hostname, setHostname] = useState(searchParams.get("hostname") ?? "");
  const [offset, setOffset] = useState(0);

  const debouncedIp = useDebouncedValue(ip.trim(), 350);
  const debouncedMac = useDebouncedValue(mac.trim(), 350);
  const debouncedHostname = useDebouncedValue(hostname.trim(), 350);

  useEffect(() => {
    setOffset(0);
  }, [debouncedIp, debouncedMac, debouncedHostname]);

  useEffect(() => {
    const next = new URLSearchParams();
    if (debouncedIp) next.set("ip", debouncedIp);
    if (debouncedMac) next.set("mac", debouncedMac);
    if (debouncedHostname) next.set("hostname", debouncedHostname);
    setSearchParams(next, { replace: true });
  }, [debouncedIp, debouncedMac, debouncedHostname, setSearchParams]);

  const devices = useApi<Page<DeviceRead>>("/devices", {
    limit: PAGE_SIZE,
    offset,
    ip_address: debouncedIp || undefined,
    mac_address: debouncedMac || undefined,
    hostname: debouncedHostname || undefined,
  });

  const filtersActive = Boolean(debouncedIp || debouncedMac || debouncedHostname);

  return (
    <div className="flex flex-col gap-6">
      <PageHead
        title="Devices"
        lede="Inventory merged from the host ARP cache and optional router SNMP neighbour tables. Devices are identified by MAC address; IP addresses are attributes, never identity."
        meta={<span>Online status is never asserted: ARP caches and neighbour tables can be stale.</span>}
        freshness={<Freshness states={[devices]} />}
        actions={
          <button type="button" className="btn btn--outline btn--sm" onClick={devices.reload}>
            Reload devices
          </button>
        }
      />

      <section className="panel p-4" aria-label="Device filters">
        <div className="grid gap-3 sm:grid-cols-3">
          <label className="flex flex-col gap-1">
            <span className="mono-label">IP address (exact)</span>
            <input
              className="input"
              value={ip}
              onChange={(event) => setIp(event.target.value)}
              placeholder="192.168.1.10"
              inputMode="decimal"
              autoComplete="off"
              spellCheck={false}
            />
          </label>
          <label className="flex flex-col gap-1">
            <span className="mono-label">MAC address</span>
            <input
              className="input"
              value={mac}
              onChange={(event) => setMac(event.target.value)}
              placeholder="aa:bb:cc:dd:ee:ff"
              autoComplete="off"
              spellCheck={false}
            />
          </label>
          <label className="flex flex-col gap-1">
            <span className="mono-label">Hostname contains</span>
            <input
              className="input"
              value={hostname}
              onChange={(event) => setHostname(event.target.value)}
              placeholder="phone"
              autoComplete="off"
              spellCheck={false}
            />
          </label>
        </div>
        {filtersActive ? (
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <button
              type="button"
              className="btn btn--ghost btn--sm"
              onClick={() => {
                setIp("");
                setMac("");
                setHostname("");
              }}
            >
              Clear filters
            </button>
            <span className="text-xs text-muted">Filters apply as you type.</span>
          </div>
        ) : null}
      </section>

      {devices.error ? (
        <ErrorState message={devices.error} onRetry={devices.reload} />
      ) : devices.loading && !devices.data ? (
        <LoadingState label="Loading devices…" />
      ) : !devices.data || devices.data.total === 0 ? (
        <EmptyState title={filtersActive ? "No devices match these filters" : "No devices discovered yet"}>
          {filtersActive
            ? "Clear the filters or try another IP, MAC or hostname fragment."
            : "Enable API polling (HOMENET_API_POLL_ENABLED=true) so inventory collection runs. Devices require a MAC address from ARP or the SNMP neighbour table."}
        </EmptyState>
      ) : (
        <>
          <div className="hidden md:block">
            <div className="panel overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Device</th>
                    <th>MAC address</th>
                    <th>Current IPs</th>
                    <th>Confidence</th>
                    <th>Flags</th>
                    <th>First seen</th>
                    <th>Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {devices.data.items.map((device) => (
                    <tr key={device.device_id}>
                      <td className="min-w-[160px]">
                        <Link to={`/devices/${encodeURIComponent(device.device_id)}`} className="link font-medium">
                          {device.hostname || device.mac_address}
                        </Link>
                        <p className="mono-data text-[11px] text-muted">{device.device_id}</p>
                      </td>
                      <td className="mono-data whitespace-nowrap text-xs">{device.mac_address}</td>
                      <td className="mono-data text-xs">
                        {device.current_ip_addresses.length ? device.current_ip_addresses.join(", ") : "—"}
                      </td>
                      <td>
                        <StatusChip tone={confidenceTone(device.identity_confidence)}>
                          {device.identity_confidence ?? "unknown"}
                        </StatusChip>
                      </td>
                      <td>
                        <DeviceFlags device={device} />
                      </td>
                      <td className="mono-data whitespace-nowrap text-xs">{formatDate(device.first_seen)}</td>
                      <td className="mono-data whitespace-nowrap text-xs">{formatDateTime(device.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="flex flex-col gap-3 md:hidden">
            {devices.data.items.map((device) => (
              <article key={device.device_id} className="panel p-4">
                <Link
                  to={`/devices/${encodeURIComponent(device.device_id)}`}
                  className="link font-display text-md font-semibold"
                >
                  {device.hostname || device.mac_address}
                </Link>
                <p className="mono-data mt-1 break-all text-xs text-muted">{device.mac_address}</p>
                <p className="mono-data mt-1 text-xs text-ink-2">
                  {device.current_ip_addresses.length ? device.current_ip_addresses.join(", ") : "No current IP"}
                </p>
                <div className="mt-3 flex flex-wrap items-center gap-2">
                  <StatusChip tone={confidenceTone(device.identity_confidence)}>
                    Confidence: {device.identity_confidence ?? "unknown"}
                  </StatusChip>
                  <DeviceFlags device={device} />
                </div>
                <p className="mt-2 font-mono text-[11px] text-muted">
                  First seen {formatDate(device.first_seen)} · Last seen {formatDateTime(device.last_seen)}
                </p>
              </article>
            ))}
          </div>

          <Pagination
            total={devices.data.total}
            limit={devices.data.limit}
            offset={devices.data.offset}
            onChange={setOffset}
            unit="devices"
          />
        </>
      )}
    </div>
  );
}

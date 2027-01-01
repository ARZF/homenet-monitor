import { Link, useOutletContext } from "react-router-dom";

import { useApi } from "../api/hooks";
import type {
  AdapterStatusRead,
  DeviceRead,
  IpfixAdapterStatusResponse,
  Page,
  TrafficSampleRead,
  TrafficSummaryResponse,
} from "../api/types";
import { CoverageChip, ReliabilityChip, StatusChip } from "../components/Badges";
import { TrafficSummaryChart } from "../components/Charts";
import type { ShellContext } from "../components/AppShell";
import { EmptyState, ErrorState, Freshness, KeyValue, LoadingState, PageHead, SectionHead } from "../components/DataState";
import {
  formatBytes,
  formatDateTime,
  formatDuration,
  formatNumber,
} from "../lib/format";
import {
  describeCollectionRunStatus,
  describeIpfixState,
  describePersistedStatus,
  describeSnmpStatus,
  DIRECTION_LABEL,
  SCOPE_META,
} from "../lib/ipfix";

function runStatusTone(status: string | null | undefined): "ok" | "warn" | "danger" | "unknown" {
  if (status === "success") return "ok";
  if (status === "partial") return "warn";
  if (status === "error") return "danger";
  return "unknown";
}

function entityLabel(sample: TrafficSampleRead): string {
  if (sample.measurement_scope === "device") return sample.device_id ?? "unknown device";
  return sample.interface_id !== null ? `interface #${sample.interface_id}` : "unknown interface";
}

export function DashboardPage() {
  const { status } = useOutletContext<ShellContext>();
  const devices = useApi<Page<DeviceRead>>("/devices", { limit: 6, offset: 0 });
  const ipfix = useApi<IpfixAdapterStatusResponse>("/adapters/ipfix/status");
  const summary = useApi<TrafficSummaryResponse>("/traffic/summary", { interval: "hour" });
  const recent = useApi<Page<TrafficSampleRead>>("/traffic/history", { limit: 8, offset: 0 });

  const reloadAll = () => {
    status.reload();
    devices.reload();
    ipfix.reload();
    summary.reload();
    recent.reload();
  };

  const run = status.data?.last_collection_run ?? null;
  const adapters: AdapterStatusRead[] = status.data?.adapters ?? [];
  const snmpAdapter = adapters.find((item) => item.adapter_name === "snmp-if-mib") ?? null;
  const ipfixLive = ipfix.data ?? null;
  const ipfixState = describeIpfixState(ipfixLive?.status);

  return (
    <div className="flex flex-col gap-10">
      <PageHead
        title="Network overview"
        lede="What this host can see right now. Interface counters from SNMP and per-device flows from IPFIX are separate measurements — they are never added together."
        meta={
          <>
            <span>Source: FastAPI /api/v1</span>
            {status.data ? <span>Database: {status.data.database.status}</span> : null}
            {run ? (
              <span>
                Last run #{run.id} · {formatDateTime(run.started_at)} · {run.trigger}
              </span>
            ) : (
              <span>No collection run persisted yet</span>
            )}
          </>
        }
        actions={
          <button type="button" className="btn btn--outline btn--sm" onClick={reloadAll}>
            Reload data
          </button>
        }
        freshness={<Freshness states={[status, devices, ipfix, summary, recent]} />}
      />

      {status.error ? (
        <ErrorState
          title="App status is unavailable"
          message={status.error}
          onRetry={status.reload}
        />
      ) : !status.data ? (
        <LoadingState label="Loading app status…" />
      ) : (
        <section className="graphite-panel reveal" style={{ "--i": 0 } as React.CSSProperties} aria-label="Live instrumentation">
          <div className="grid gap-px sm:grid-cols-2 lg:grid-cols-4" style={{ background: "var(--color-graphite-rule)" }}>
            <div className="p-4" style={{ background: "var(--color-graphite)" }}>
              <p className="mono-label">Collection run</p>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <StatusChip tone={runStatusTone(run?.status)}>
                  {describeCollectionRunStatus(run?.status)}
                </StatusChip>
                {run ? (
                  <StatusChip tone={run.complete ? "ok" : "warn"}>
                    {run.complete ? "Pass complete" : "Pass incomplete"}
                  </StatusChip>
                ) : null}
              </div>
              <p className="mt-2 text-xs" style={{ color: "var(--color-graphite-muted)" }}>
                {run
                  ? `Finished ${formatDateTime(run.finished_at)} · SNMP ${describeSnmpStatus(run.snmp_status)} · IPFIX ${describePersistedStatus(run.ipfix_status)}`
                  : "No run stored yet. Enable API polling or save a collector result."}
              </p>
            </div>
            <div className="p-4" style={{ background: "var(--color-graphite)" }}>
              <p className="mono-label">API polling</p>
              <p className="mono-data mt-2 text-base">
                {status.data.polling.enabled ? "Enabled" : "Disabled"}
                <span style={{ color: "var(--color-graphite-muted)" }}> · </span>
                {status.data.polling.running ? "running" : "stopped"}
              </p>
              <p className="mt-2 text-xs" style={{ color: "var(--color-graphite-muted)" }}>
                Every {formatDuration(status.data.polling.interval_seconds)} · last attempt{" "}
                {formatDateTime(status.data.polling.last_attempt_at)}
              </p>
            </div>
            <div className="p-4" style={{ background: "var(--color-graphite)" }}>
              <p className="mono-label">IPFIX runtime</p>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <StatusChip tone={ipfixState.tone}>{ipfixState.label}</StatusChip>
              </div>
              <p className="mt-2 text-xs" style={{ color: "var(--color-graphite-muted)" }}>
                {ipfixLive ? ipfixState.summary : ipfix.error ? `Status unavailable: ${ipfix.error}` : "Checking runtime state…"}
              </p>
            </div>
            <div className="p-4" style={{ background: "var(--color-graphite)" }}>
              <p className="mono-label">SNMP target (persisted)</p>
              <p className="mono-data mt-2 text-base">
                {snmpAdapter?.config && typeof snmpAdapter.config.host === "string"
                  ? `${snmpAdapter.config.host}:${String(snmpAdapter.config.port ?? "")}`
                  : "Not configured"}
              </p>
              <p className="mt-2 text-xs" style={{ color: "var(--color-graphite-muted)" }}>
                {snmpAdapter
                  ? `${describeSnmpStatus(snmpAdapter.status)} · checked ${formatDateTime(snmpAdapter.last_checked_at)}`
                  : "No persisted SNMP adapter status yet."}
              </p>
            </div>
          </div>
          <p className="border-t px-4 py-2 font-mono text-[11px]" style={{ borderColor: "var(--color-graphite-rule)", color: "var(--color-graphite-muted)" }}>
            “Pass complete” only describes that collection pass (gateway + SNMP answered, no errors or truncation). It is not proof of network coverage.
          </p>
        </section>
      )}

      <section aria-labelledby="capabilities-heading">
        <SectionHead
          id="capabilities-heading"
          title="Monitoring capabilities"
          note="Two independent measurements with different scopes. Neither replaces the other."
        />
        <div className="grid gap-4 lg:grid-cols-[1.1fr_0.9fr]">
          <div className="panel p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="font-display text-md font-semibold text-ink">Interface traffic · SNMP IF-MIB</h3>
              <StatusChip tone={snmpAdapter?.healthy ? "ok" : snmpAdapter ? "warn" : "unknown"}>
                {snmpAdapter ? describeSnmpStatus(snmpAdapter.status) : "No persisted status"}
              </StatusChip>
            </div>
            <p className="mt-2 max-w-[65ch] text-sm text-ink-2">
              Per-interface counters collected from the router over SNMP. Scope is the interface: these numbers are never divided among devices.
            </p>
            <dl className="mt-4 grid grid-cols-2 gap-4">
              <KeyValue label="Scope">Interface (IF-MIB)</KeyValue>
              <KeyValue label="Reliability">Exact deltas (normal/wrapped)</KeyValue>
              <KeyValue label="Last persisted status" mono>
                {snmpAdapter ? describeSnmpStatus(snmpAdapter.status) : "—"}
              </KeyValue>
              <KeyValue label="Adapter" mono>
                {snmpAdapter?.adapter_name ?? "snmp-if-mib"}
              </KeyValue>
            </dl>
            <p className="mt-4 text-sm">
              <Link to="/interfaces" className="link">
                Inspect interfaces
              </Link>
            </p>
          </div>

          <div className="panel p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="font-display text-md font-semibold text-ink">Device traffic · IPFIX</h3>
              <StatusChip tone={ipfixState.tone}>{ipfixState.label}</StatusChip>
            </div>
            <p className="mt-2 max-w-[65ch] text-sm text-ink-2">{ipfixState.explanation}</p>
            <dl className="mt-4 grid grid-cols-2 gap-4">
              <KeyValue label="Per-device traffic">
                {ipfixLive?.capabilities.per_device_traffic ? "Available" : "Not available"}
              </KeyValue>
              <KeyValue label="Reliability modes" mono>
                {ipfixLive?.capabilities.reliability_modes?.join(", ") || "—"}
              </KeyValue>
              <KeyValue label="Config / runtime state" mono>
                {ipfixLive ? `${ipfixLive.config_state} / ${ipfixLive.runtime_state}` : "—"}
              </KeyValue>
              <KeyValue label="Inventory snapshot" mono>
                {ipfixLive
                  ? ipfixLive.inventory.collected_at
                    ? `${formatNumber(ipfixLive.inventory.device_count)} devices · ${formatDateTime(ipfixLive.inventory.collected_at)}`
                    : "No live snapshot yet"
                  : "—"}
              </KeyValue>
            </dl>
            {ipfixLive?.last_persisted ? (
              <p className="mt-3 border-t border-rule pt-3 text-xs text-muted">
                Last persisted observation (historical, not live): {describePersistedStatus(ipfixLive.last_persisted.status)} · checked{" "}
                {formatDateTime(ipfixLive.last_persisted.last_checked_at)}
              </p>
            ) : null}
            <p className="mt-4 text-sm">
              <Link to="/adapters" className="link">
                Inspect adapters &amp; diagnostics
              </Link>
            </p>
          </div>
        </div>
      </section>

      <section aria-labelledby="devices-heading">
        <SectionHead
          id="devices-heading"
          title="Discovered devices"
          note="Built from the host ARP cache and optional router neighbour tables. Online status is always unknown: caches can be stale and liveness is never asserted."
          action={
            <Link to="/devices" className="link text-sm">
              All devices →
            </Link>
          }
        />
        {devices.error ? (
          <ErrorState message={devices.error} onRetry={devices.reload} />
        ) : devices.loading && !devices.data ? (
          <LoadingState label="Loading devices…" />
        ) : !devices.data || devices.data.total === 0 ? (
          <EmptyState title="No devices discovered yet">
            Inventory runs when API polling is enabled (HOMENET_API_POLL_ENABLED=true), even if IPFIX is disabled. Devices need a MAC
            address from ARP or the router neighbour table; IP addresses alone never create a device.
          </EmptyState>
        ) : (
          <div className="panel overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rule px-4 py-3">
              <p className="mono-data text-xs text-muted">
                {formatNumber(devices.data.total)} device{devices.data.total === 1 ? "" : "s"} in inventory
              </p>
              <p className="mono-label">Showing {devices.data.items.length}</p>
            </div>
            <ul className="divide-y divide-rule">
              {devices.data.items.map((device) => (
                <li key={device.device_id} className="flex flex-col gap-1 px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
                  <div className="min-w-0">
                    <Link
                      to={`/devices/${encodeURIComponent(device.device_id)}`}
                      className="font-medium text-ink hover:text-accent"
                    >
                      {device.hostname || device.mac_address}
                    </Link>
                    <p className="mono-data text-xs text-muted">
                      {device.mac_address} · {device.current_ip_addresses.length ? device.current_ip_addresses.join(", ") : "no current IP"}
                    </p>
                  </div>
                  <div className="flex shrink-0 flex-wrap items-center gap-2">
                    {device.metadata.ambiguous === true ? <StatusChip tone="warn">Ambiguous IP</StatusChip> : null}
                    <StatusChip tone="unknown">Online status unknown</StatusChip>
                    <span className="mono-label">Confidence {device.identity_confidence ?? "—"}</span>
                  </div>
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      <section aria-labelledby="traffic-heading">
        <SectionHead
          id="traffic-heading"
          title="Traffic overview · last 24 hours"
          note="Hourly buckets, split by measurement scope and reliability. Exact, sampled and unknown reliability are never merged; coverage is unknown unless proven."
          action={
            <Link to="/traffic" className="link text-sm">
              Open traffic history →
            </Link>
          }
        />
        {summary.error ? (
          <ErrorState message={summary.error} onRetry={summary.reload} />
        ) : summary.loading && !summary.data ? (
          <LoadingState label="Loading traffic summary…" />
        ) : (
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="panel p-5">
              <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
                <h3 className="font-display text-md font-semibold text-ink">{SCOPE_META.device.label}</h3>
                <span className="mono-label">Scope: device</span>
              </div>
              <p className="mb-4 text-xs text-muted">
                Upload/download per inventory device, attributed from IPFIX flows. Never added to interface measurements.
              </p>
              <TrafficSummaryChart buckets={summary.data?.buckets ?? []} scope="device" interval="hour" />
            </div>
            <div className="panel p-5">
              <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
                <h3 className="font-display text-md font-semibold text-ink">{SCOPE_META.interface.label}</h3>
                <span className="mono-label">Scope: interface</span>
              </div>
              <p className="mb-4 text-xs text-muted">
                Inbound/outbound interface deltas from SNMP IF-MIB counters. Never divided among devices.
              </p>
              <TrafficSummaryChart buckets={summary.data?.buckets ?? []} scope="interface" interval="hour" />
            </div>
          </div>
        )}
      </section>

      <section aria-labelledby="recent-heading">
        <SectionHead
          id="recent-heading"
          title="Recent traffic activity"
          note="Latest persisted samples (last 24 hours by default). An empty list means no samples were persisted — not zero traffic."
        />
        {recent.error ? (
          <ErrorState message={recent.error} onRetry={recent.reload} />
        ) : recent.loading && !recent.data ? (
          <LoadingState label="Loading recent samples…" />
        ) : !recent.data || recent.data.total === 0 ? (
          <EmptyState title="No recent traffic samples">
            Samples appear here after a collection pass persists traffic. Interface samples need SNMP; device samples need IPFIX flows
            attributed to a device in the inventory snapshot.
          </EmptyState>
        ) : (
          <>
            <div className="hidden md:block">
              <div className="panel overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Scope</th>
                      <th>Entity</th>
                      <th>Direction</th>
                      <th className="text-right">Bytes</th>
                      <th>Reliability</th>
                      <th>Coverage</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recent.data.items.map((sample) => (
                      <tr key={sample.id}>
                        <td className="mono-data whitespace-nowrap text-xs">{formatDateTime(sample.timestamp)}</td>
                        <td>
                          <StatusChip tone={sample.measurement_scope === "device" ? "accent" : "unknown"}>
                            {SCOPE_META[sample.measurement_scope].short}
                          </StatusChip>
                        </td>
                        <td className="max-w-[220px] truncate text-xs">
                          {sample.measurement_scope === "device" ? (
                            <Link to={`/devices/${encodeURIComponent(sample.device_id ?? "")}`} className="link">
                              {entityLabel(sample)}
                            </Link>
                          ) : (
                            entityLabel(sample)
                          )}
                        </td>
                        <td className="text-xs">{DIRECTION_LABEL[sample.direction] ?? sample.direction}</td>
                        <td className="mono-data whitespace-nowrap text-right text-xs">{formatBytes(sample.bytes)}</td>
                        <td>
                          <ReliabilityChip reliability={sample.reliability} />
                        </td>
                        <td>
                          <CoverageChip coverage={sample.coverage} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
            <div className="flex flex-col gap-3 md:hidden">
              {recent.data.items.map((sample) => (
                <article key={sample.id} className="panel p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <StatusChip tone={sample.measurement_scope === "device" ? "accent" : "unknown"}>
                      {SCOPE_META[sample.measurement_scope].short}
                    </StatusChip>
                    <span className="mono-data text-xs">{formatBytes(sample.bytes)}</span>
                  </div>
                  <p className="mt-2 break-all text-xs text-ink-2">
                    {sample.measurement_scope === "device" ? (
                      <Link to={`/devices/${encodeURIComponent(sample.device_id ?? "")}`} className="link">
                        {entityLabel(sample)}
                      </Link>
                    ) : (
                      entityLabel(sample)
                    )}
                  </p>
                  <p className="mono-data mt-1 text-[11px] text-muted">
                    {formatDateTime(sample.timestamp)} · {DIRECTION_LABEL[sample.direction] ?? sample.direction}
                  </p>
                  <div className="mt-2 flex flex-wrap gap-2">
                    <ReliabilityChip reliability={sample.reliability} />
                    <CoverageChip coverage={sample.coverage} />
                  </div>
                </article>
              ))}
            </div>
          </>
        )}
      </section>
    </div>
  );
}

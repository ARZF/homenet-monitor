import { Link, useOutletContext } from "react-router-dom";

import { useApi, useDocumentTitle } from "../api/hooks";
import type {
  AdapterStatusRead,
  IpfixAdapterStatusResponse,
  IpfixConfigView,
  IpfixDiagnosticView,
} from "../api/types";
import type { ShellContext } from "../components/AppShell";
import { BooleanChip, StatusChip } from "../components/Badges";
import { EmptyState, ErrorState, Freshness, KeyValue, LoadingState, Notice, PageHead, SectionHead } from "../components/DataState";
import { asString, formatBoolean, formatDateTime, formatDuration, formatNumber } from "../lib/format";
import {
  describeCollectionRunStatus,
  describeIpfixState,
  describePersistedStatus,
  describeSnmpStatus,
  diagnosticSummary,
  IPFIX_STATE_META,
} from "../lib/ipfix";

function DiagnosticsTable({ items, emptyLabel }: { items: IpfixDiagnosticView[]; emptyLabel: string }) {
  if (items.length === 0) {
    return <p className="text-sm text-muted">{emptyLabel}</p>;
  }
  return (
    <div className="overflow-x-auto">
      <table className="data-table">
        <thead>
          <tr>
            <th>Code</th>
            <th>Detail</th>
            <th>Exporter / template</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item, index) => (
            <tr key={`${item.code}-${index}`}>
              <td className="mono-data whitespace-nowrap text-xs">{item.code}</td>
              <td className="max-w-[60ch] text-xs">{item.detail}</td>
              <td className="mono-data whitespace-nowrap text-xs text-muted">{diagnosticSummary(item) || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function SafeConfig({ config }: { config: IpfixConfigView | null }) {
  if (!config) {
    return (
      <p className="text-sm text-muted">
        No safe configuration view is available — the current IPFIX configuration is invalid or could not be read.
      </p>
    );
  }
  return (
    <dl className="grid grid-cols-2 gap-4 sm:grid-cols-3">
      <KeyValue label="Bind host" mono>
        {config.bind_host ?? "—"}
      </KeyValue>
      <KeyValue label="Bind port" mono>
        {config.bind_port ?? "—"}
      </KeyValue>
      <KeyValue label="Enabled" mono>
        {formatBoolean(config.enabled)}
      </KeyValue>
      <KeyValue label="Local subnets" mono>
        {config.local_subnets.length ? config.local_subnets.join(", ") : "—"}
      </KeyValue>
      <KeyValue label="Router addresses" mono>
        {config.router_addresses.length ? config.router_addresses.join(", ") : "none"}
      </KeyValue>
      <KeyValue label="Allowed exporters" mono>
        {config.allowed_exporters.length ? config.allowed_exporters.join(", ") : "any reachable source"}
      </KeyValue>
      <KeyValue label="Template lifetime" mono>
        {config.template_lifetime_seconds !== null ? `${config.template_lifetime_seconds} s` : "—"}
      </KeyValue>
      <KeyValue label="Collection interval" mono>
        {config.collection_interval_seconds !== null ? `${config.collection_interval_seconds} s` : "—"}
      </KeyValue>
      <KeyValue label="Inventory refresh" mono>
        {config.inventory_refresh_seconds !== null ? `${config.inventory_refresh_seconds} s` : "—"}
      </KeyValue>
      <KeyValue label="Max datagram bytes" mono>
        {config.max_datagram_bytes ?? "—"}
      </KeyValue>
      <KeyValue label="Max exporters" mono>
        {config.max_exporters ?? "—"}
      </KeyValue>
      <KeyValue label="Max templates / exporter" mono>
        {config.max_templates_per_exporter ?? "—"}
      </KeyValue>
      <KeyValue label="Duplicate window" mono>
        {config.duplicate_window ?? "—"}
      </KeyValue>
    </dl>
  );
}

function JsonDetails({ label, value }: { label: string; value: unknown }) {
  return (
    <details>
      <summary className="mono-label cursor-pointer">{label}</summary>
      <pre className="mono-data mt-2 max-h-64 overflow-auto rounded-sm border border-rule bg-paper-2 p-3 text-xs">
        {JSON.stringify(value, null, 2)}
      </pre>
    </details>
  );
}

function AdapterRowCard({ row }: { row: AdapterStatusRead }) {
  return (
    <article className="panel p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <h3 className="font-display text-md font-semibold text-ink">{row.adapter_name}</h3>
          <p className="mono-label mt-0.5">source: {row.source}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <StatusChip tone="unknown">Persisted</StatusChip>
          <StatusChip tone={row.healthy ? "ok" : row.enabled ? "warn" : "unknown"}>
            {row.healthy ? "Healthy (persisted)" : row.enabled ? "Unhealthy (persisted)" : "Disabled (persisted)"}
          </StatusChip>
        </div>
      </div>
      <dl className="mt-4 grid grid-cols-2 gap-4 sm:grid-cols-4">
        <KeyValue label="Status" mono>
          {row.source === "ipfix" ? describePersistedStatus(row.status) : describeSnmpStatus(row.status)}
        </KeyValue>
        <KeyValue label="Enabled / configured">
          <span className="flex flex-wrap gap-2">
            <BooleanChip value={row.enabled} trueLabel="Enabled" falseLabel="Disabled" />
            <BooleanChip value={row.configured} trueLabel="Configured" falseLabel="Not configured" />
          </span>
        </KeyValue>
        <KeyValue label="Last checked" mono>
          {formatDateTime(row.last_checked_at)}
        </KeyValue>
        <KeyValue label="Last success" mono>
          {formatDateTime(row.last_success_at)}
        </KeyValue>
      </dl>
      {row.last_error ? (
        <p className="mt-3 rounded-sm border border-rule bg-paper-2 px-3 py-2 text-xs text-ink-2">
          <span className="mono-label mr-2">Last error</span>
          {row.last_error}
        </p>
      ) : null}
      <div className="mt-4 grid gap-3 sm:grid-cols-2">
        <JsonDetails label="Safe config (persisted)" value={row.config} />
        <JsonDetails label="Capabilities (persisted)" value={row.capabilities} />
      </div>
    </article>
  );
}

export function AdaptersPage() {
  useDocumentTitle("Adapters");
  // Reuse the single /status request owned by the app shell (no duplicate request).
  const { status } = useOutletContext<ShellContext>();
  const adapters = useApi<AdapterStatusRead[]>("/adapters");
  const ipfix = useApi<IpfixAdapterStatusResponse>("/adapters/ipfix/status");

  const reloadAll = () => {
    status.reload();
    adapters.reload();
    ipfix.reload();
  };

  const live = ipfix.data ?? null;
  const state = describeIpfixState(live?.status);
  const snmpRow = adapters.data?.find((row) => row.adapter_name === "snmp-if-mib") ?? null;
  const lastRun = status.data?.last_collection_run ?? null;
  const ignoredEntries = Object.entries(live?.ignored_flow_counts ?? {});
  const reliabilityModes = live?.capabilities.reliability_modes ?? [];

  return (
    <div className="flex flex-col gap-8">
      <PageHead
        title="Adapters"
        lede="Live IPFIX runtime state, safe configuration, diagnostics and the last persisted adapter snapshots. Persisted rows are historical — they may come from a previous application run."
        meta={<span>Live IPFIX state comes from GET /api/v1/adapters/ipfix/status (current process).</span>}
        actions={
          <button type="button" className="btn btn--outline btn--sm" onClick={reloadAll}>
            Reload adapters
          </button>
        }
        freshness={<Freshness states={[status, adapters, ipfix]} />}
      />

      <section aria-labelledby="ipfix-live-heading">
        <SectionHead
          id="ipfix-live-heading"
          title="IPFIX runtime status · live"
          note="Derived from the current configuration and the receiver in this process. A status persisted by a previous run is never shown as live."
        />
        {ipfix.error ? (
          <ErrorState title="Live IPFIX status could not be loaded" message={ipfix.error} onRetry={ipfix.reload} />
        ) : !live ? (
          <LoadingState label="Probing live IPFIX state…" />
        ) : (
          <div className="flex flex-col gap-4">
            <div className="graphite-panel reveal" style={{ "--i": 0 } as React.CSSProperties}>
              <div className="flex flex-col gap-4 p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="mono-label">Live status</p>
                    <div className="mt-2 flex flex-wrap items-center gap-2">
                      <StatusChip tone={state.tone}>{state.label}</StatusChip>
                      <span className="mono-data text-xs" style={{ color: "var(--color-graphite-muted)" }}>
                        status = {live.status}
                      </span>
                    </div>
                    <p className="mt-2 max-w-[70ch] text-sm">{state.summary}</p>
                    <p className="mt-1 max-w-[70ch] text-xs" style={{ color: "var(--color-graphite-muted)" }}>
                      {state.explanation}
                    </p>
                  </div>
                </div>
                <dl className="grid grid-cols-2 gap-4 border-t pt-4 sm:grid-cols-4" style={{ borderColor: "var(--color-graphite-rule)" }}>
                  <div>
                    <dt className="mono-label">Config state</dt>
                    <dd className="mono-data mt-0.5 text-sm">{live.config_state}</dd>
                  </div>
                  <div>
                    <dt className="mono-label">Runtime state</dt>
                    <dd className="mono-data mt-0.5 text-sm">{live.runtime_state}</dd>
                  </div>
                  <div>
                    <dt className="mono-label">Enabled / configured / healthy</dt>
                    <dd className="mono-data mt-0.5 text-sm">
                      {formatBoolean(live.enabled)} / {formatBoolean(live.configured)} / {formatBoolean(live.healthy)}
                    </dd>
                  </div>
                  <div>
                    <dt className="mono-label">Traffic observed</dt>
                    <dd className="mono-data mt-0.5 text-sm">
                      {live.traffic_observed === null ? "unknown" : live.traffic_observed ? "yes" : "no"}
                    </dd>
                  </div>
                </dl>
                {live.last_error ? (
                  <p className="rounded-sm border px-3 py-2 text-xs" style={{ borderColor: "var(--color-graphite-rule)", background: "var(--color-graphite-2)" }}>
                    <span className="mono-label mr-2">Live last error</span>
                    {live.last_error}
                  </p>
                ) : null}
              </div>
            </div>

            <div>
              <h3 className="font-display text-md font-semibold text-ink">Live state reference</h3>
              <p className="mt-1 max-w-[72ch] text-xs text-muted">
                The five required runtime states and what each one means. The current state is highlighted.
              </p>
              <ul
                className="mt-4 grid overflow-hidden rounded-md border border-rule sm:grid-cols-2 lg:grid-cols-3"
                style={{ gap: "1px", background: "var(--color-rule)" }}
              >
                {(Object.keys(IPFIX_STATE_META) as (keyof typeof IPFIX_STATE_META)[])
                  .filter((key) => key !== "unknown")
                  .map((key) => {
                    const meta = IPFIX_STATE_META[key];
                    const active = live.status === key;
                    return (
                      <li
                        key={key}
                        className="p-4"
                        style={{
                          background: active ? "var(--color-accent-soft)" : "var(--color-paper)",
                          boxShadow: active ? "inset 2px 0 0 var(--color-accent)" : undefined,
                        }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="mono-data text-xs text-ink">{key}</span>
                          {active ? <StatusChip tone="accent">Current</StatusChip> : null}
                        </div>
                        <p className="mt-1 text-sm font-medium text-ink">{meta.label}</p>
                        <p className="mt-1 text-xs text-ink-2">{meta.summary}</p>
                      </li>
                    );
                  })}
              </ul>
            </div>

            <div className="grid gap-4 lg:grid-cols-[1.05fr_0.95fr]">
              <div className="panel p-5">
                <h3 className="font-display text-md font-semibold text-ink">Safe configuration (current)</h3>
                <p className="mt-1 mb-4 text-xs text-muted">
                  Safe summary of the current IPFIX configuration. IPFIX configuration contains no credentials; values are never invented when
                  the configuration is invalid.
                </p>
                <SafeConfig config={live.config} />
              </div>
              <div className="panel p-5">
                <h3 className="font-display text-md font-semibold text-ink">Capabilities (live)</h3>
                <dl className="mt-4 grid grid-cols-2 gap-4">
                  <KeyValue label="Per-device traffic">
                    <StatusChip tone={live.capabilities.per_device_traffic ? "ok" : "unknown"}>
                      {live.capabilities.per_device_traffic ? "Available" : "Not available"}
                    </StatusChip>
                  </KeyValue>
                  <KeyValue label="Configured">
                    <BooleanChip value={live.capabilities.configured} />
                  </KeyValue>
                  <KeyValue label="Reliability modes" mono>
                    {reliabilityModes.length ? reliabilityModes.join(", ") : "—"}
                  </KeyValue>
                  <KeyValue label="Identity basis" mono>
                    {live.capabilities.identity_basis ?? "—"}
                  </KeyValue>
                  <KeyValue label="Supported sources" mono>
                    {live.capabilities.supported_sources?.join(", ") || "—"}
                  </KeyValue>
                  <KeyValue label="Supported directions" mono>
                    {live.capabilities.supported_directions?.join(", ") || "—"}
                  </KeyValue>
                  <KeyValue label="Separates LAN-local traffic" mono>
                    {formatBoolean(live.capabilities.separates_lan_local_traffic)}
                  </KeyValue>
                  <KeyValue label="Adapter" mono>
                    {live.capabilities.adapter ?? "ipfix-flow-receiver"}
                  </KeyValue>
                </dl>
              </div>
            </div>

            <div className="grid gap-4 lg:grid-cols-[1.05fr_0.95fr]">
              <div className="panel p-5">
                <h3 className="font-display text-md font-semibold text-ink">Live diagnostics</h3>
                <p className="mt-1 mb-3 text-xs text-muted">
                  Protocol and attribution diagnostics from the current receiver process. An empty list means no diagnostic was recorded — not
                  proof that no flows were dropped by the network.
                </p>
                <DiagnosticsTable items={live.diagnostics} emptyLabel="No diagnostics from the current receiver." />
              </div>
              <div className="panel p-5">
                <h3 className="font-display text-md font-semibold text-ink">Ignored flows &amp; inventory snapshot</h3>
                <p className="mono-label mt-4">Ignored flow counts</p>
                {ignoredEntries.length === 0 ? (
                  <p className="mt-1 text-sm text-muted">No ignored flows reported.</p>
                ) : (
                  <ul className="mt-2 flex flex-wrap gap-2">
                    {ignoredEntries.map(([reason, count]) => (
                      <li key={reason} className="chip">
                        {reason}: {formatNumber(count)}
                      </li>
                    ))}
                  </ul>
                )}
                <p className="mono-label mt-5">Inventory snapshot used for attribution</p>
                {live.inventory.collected_at === null ? (
                  <p className="mt-1 text-sm text-muted">
                    No inventory snapshot has been collected in this process yet — attribution state is unknown, not zero devices.
                  </p>
                ) : null}
                <dl className="mt-2 grid grid-cols-2 gap-4">
                  <KeyValue label="Devices" mono>
                    {live.inventory.collected_at ? formatNumber(live.inventory.device_count) : "—"}
                  </KeyValue>
                  <KeyValue label="Collected at" mono>
                    {formatDateTime(live.inventory.collected_at)}
                  </KeyValue>
                  <KeyValue label="Refresh interval" mono>
                    {live.inventory.refresh_interval_seconds !== null
                      ? `${live.inventory.refresh_interval_seconds} s`
                      : "—"}
                  </KeyValue>
                  <KeyValue label="Refresh due" mono>
                    {formatBoolean(live.inventory.refresh_due)}
                  </KeyValue>
                  <KeyValue label="Truncated" mono>
                    {formatBoolean(live.inventory.truncated)}
                  </KeyValue>
                  <KeyValue label="Source errors" mono>
                    {formatNumber(live.inventory.source_error_count)}
                  </KeyValue>
                </dl>
                {live.inventory.error ? (
                  <p className="mt-3 text-xs" style={{ color: "var(--color-danger)" }}>
                    Inventory error: {live.inventory.error}
                  </p>
                ) : null}
                <p className="mt-3 text-xs text-muted">{live.inventory.attribution_limitation}</p>
              </div>
            </div>

            <div className="panel p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-display text-md font-semibold text-ink">Last persisted observation</h3>
                <StatusChip tone="unknown">Historical · not live</StatusChip>
              </div>
              <p className="mt-1 text-xs text-muted">
                Written by a collection run — possibly a previous application run. This is history, never the current runtime state.
              </p>
              {live.last_persisted ? (
                <>
                  <dl className="mt-4 grid grid-cols-2 gap-4 sm:grid-cols-4">
                    <KeyValue label="Persisted status" mono>
                      {describePersistedStatus(live.last_persisted.status)}
                    </KeyValue>
                    <KeyValue label="Enabled / configured / healthy" mono>
                      {formatBoolean(live.last_persisted.enabled)} / {formatBoolean(live.last_persisted.configured)} /{" "}
                      {formatBoolean(live.last_persisted.healthy)}
                    </KeyValue>
                    <KeyValue label="Last checked" mono>
                      {formatDateTime(live.last_persisted.last_checked_at)}
                    </KeyValue>
                    <KeyValue label="Last success" mono>
                      {formatDateTime(live.last_persisted.last_success_at)}
                    </KeyValue>
                    <KeyValue label="Collection run" mono>
                      {live.last_persisted.collection_run_id !== null ? `#${live.last_persisted.collection_run_id}` : "—"}
                    </KeyValue>
                    <KeyValue label="Run started" mono>
                      {formatDateTime(live.last_persisted.collection_run_at)}
                    </KeyValue>
                  </dl>
                  {live.last_persisted.last_error ? (
                    <p className="mt-3 rounded-sm border border-rule bg-paper-2 px-3 py-2 text-xs text-ink-2">
                      <span className="mono-label mr-2">Persisted last error</span>
                      {live.last_persisted.last_error}
                    </p>
                  ) : null}
                  <p className="mt-3 text-xs text-muted">{live.last_persisted.note}</p>
                  <div className="mt-4">
                    <p className="mono-label mb-2">Persisted diagnostics</p>
                    <DiagnosticsTable items={live.last_persisted.diagnostics} emptyLabel="No persisted diagnostics." />
                  </div>
                </>
              ) : (
                <p className="mt-4 text-sm text-muted">No persisted IPFIX status yet — no collection pass has stored one.</p>
              )}
            </div>
          </div>
        )}
      </section>

      <section aria-labelledby="snmp-status-heading">
        <SectionHead
          id="snmp-status-heading"
          title="SNMP status"
          note="SNMP adapter state is read from persisted rows and the last collection run; there is no separate live SNMP status endpoint."
        />
        {adapters.error ? (
          <ErrorState title="Persisted adapters could not be loaded" message={adapters.error} onRetry={adapters.reload} />
        ) : adapters.loading && !adapters.data ? (
          <LoadingState label="Loading persisted adapters…" />
        ) : !snmpRow ? (
          <EmptyState title="No persisted SNMP adapter status">
            SNMP adapter status is stored by persistence after a collection pass. Enable API polling to collect.
          </EmptyState>
        ) : (
          <div className="panel p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="font-display text-md font-semibold text-ink">SNMP IF-MIB adapter</h3>
              <div className="flex flex-wrap gap-2">
                <StatusChip tone="unknown">Persisted</StatusChip>
                <StatusChip tone={snmpRow.healthy ? "ok" : snmpRow.enabled ? "warn" : "unknown"}>
                  {describeSnmpStatus(snmpRow.status)}
                </StatusChip>
              </div>
            </div>
            <dl className="mt-4 grid grid-cols-2 gap-4 sm:grid-cols-4">
              <KeyValue label="Target" mono>
                {snmpRow.config.host ? `${asString(snmpRow.config.host)}:${asString(snmpRow.config.port)}` : "—"}
              </KeyValue>
              <KeyValue label="Version" mono>
                {asString(snmpRow.config.version)}
              </KeyValue>
              <KeyValue label="Last checked" mono>
                {formatDateTime(snmpRow.last_checked_at)}
              </KeyValue>
              <KeyValue label="Last success" mono>
                {formatDateTime(snmpRow.last_success_at)}
              </KeyValue>
              <KeyValue label="Last collection run" mono>
                {lastRun ? `#${lastRun.id} · ${describeCollectionRunStatus(lastRun.status)} · SNMP ${describeSnmpStatus(lastRun.snmp_status)}` : "—"}
              </KeyValue>
              <KeyValue label="Run pass complete" mono>
                {lastRun ? formatBoolean(lastRun.complete) : "—"}
              </KeyValue>
            </dl>
            {snmpRow.last_error ? (
              <p className="mt-3 rounded-sm border border-rule bg-paper-2 px-3 py-2 text-xs text-ink-2">
                <span className="mono-label mr-2">Last error</span>
                {snmpRow.last_error}
              </p>
            ) : null}
            <p className="mt-3 text-xs text-muted">
              SNMP credentials are never stored or returned by the API. Interface traffic collected over SNMP is reported under{" "}
              <Link to="/interfaces" className="link">
                Interfaces
              </Link>{" "}
              and{" "}
              <Link to="/traffic" className="link">
                Traffic
              </Link>
              .
            </p>
          </div>
        )}
      </section>

      <section aria-labelledby="persisted-adapters-heading">
        <SectionHead
          id="persisted-adapters-heading"
          title="Persisted adapter snapshots"
          note="Rows from GET /api/v1/adapters, written by the last collection pass. Marked persisted (historical) — they may come from a previous application run."
        />
        {adapters.error ? (
          <ErrorState message={adapters.error} onRetry={adapters.reload} />
        ) : adapters.loading && !adapters.data ? (
          <LoadingState label="Loading persisted adapters…" />
        ) : !adapters.data || adapters.data.length === 0 ? (
          <EmptyState title="No persisted adapter rows">
            Rows appear after a collection pass is persisted. They are a historical snapshot, not live runtime state.
          </EmptyState>
        ) : (
          <div className="flex flex-col gap-4">
            {adapters.data.map((row) => (
              <AdapterRowCard key={row.adapter_name} row={row} />
            ))}
          </div>
        )}
      </section>

      {status.data?.last_persistence_error ? (
        <Notice tone="danger" title="Last persistence error">
          {status.data.last_persistence_error}
        </Notice>
      ) : null}
      {status.data?.polling.last_error ? (
        <Notice tone="warn" title="Last polling error">
          {status.data.polling.last_error} (last attempt {formatDateTime(status.data.polling.last_attempt_at)}, interval{" "}
          {formatDuration(status.data.polling.interval_seconds)})
        </Notice>
      ) : null}
    </div>
  );
}

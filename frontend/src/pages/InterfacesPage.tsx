import { useEffect, useState } from "react";

import { useApi, useDebouncedValue, useDocumentTitle } from "../api/hooks";
import type { InterfaceRead, Page, TrafficSampleRead } from "../api/types";
import { CoverageChip, ReliabilityChip, StatusChip } from "../components/Badges";
import { EmptyState, ErrorState, Freshness, KeyValue, LoadingState, PageHead, SectionHead } from "../components/DataState";
import { Pagination } from "../components/Pagination";
import { formatBytes, formatDateTime, formatRate, asString } from "../lib/format";
import { DIRECTION_LABEL, SOURCE_LABEL } from "../lib/ipfix";

const PAGE_SIZE = 25;

function elapsedSeconds(sample: TrafficSampleRead): number | null {
  const raw = sample.metadata.elapsed_seconds;
  return typeof raw === "number" && Number.isFinite(raw) && raw > 0 ? raw : null;
}

export function InterfacesPage() {
  useDocumentTitle("Interfaces");
  const [agentKey, setAgentKey] = useState("");
  const [indexFilter, setIndexFilter] = useState("");
  const [offset, setOffset] = useState(0);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const debouncedAgent = useDebouncedValue(agentKey.trim(), 350);
  const debouncedIndex = useDebouncedValue(indexFilter.trim(), 350);

  useEffect(() => {
    setOffset(0);
  }, [debouncedAgent, debouncedIndex]);

  const parsedIndex = debouncedIndex === "" ? undefined : Number(debouncedIndex);
  const indexValid = parsedIndex === undefined || (Number.isInteger(parsedIndex) && parsedIndex >= 0);

  const interfaces = useApi<Page<InterfaceRead>>(
    "/interfaces",
    {
      limit: PAGE_SIZE,
      offset,
      agent_key: debouncedAgent || undefined,
      interface_index: indexValid ? parsedIndex : undefined,
    },
    { enabled: indexValid },
  );

  const detail = useApi<InterfaceRead>(
    `/interfaces/${selectedId ?? 0}`,
    {},
    { enabled: selectedId !== null },
  );
  const samples = useApi<Page<TrafficSampleRead>>(
    "/traffic/history",
    { interface_id: selectedId ?? undefined, measurement_scope: "interface", limit: 15, offset: 0 },
    { enabled: selectedId !== null },
  );

  const selectedFromList = interfaces.data?.items.find((item) => item.id === selectedId) ?? null;

  return (
    <div className="flex flex-col gap-6">
      <PageHead
        title="Interfaces"
        lede="Interfaces discovered on the configured SNMP agent, with persisted interface-scope traffic samples. Interface counters are router measurements and are never divided among devices."
        meta={<span>Agent key = SNMP host:port · ifIndex is unique per agent</span>}
        freshness={<Freshness states={[interfaces, detail, samples]} />}
        actions={
          <button
            type="button"
            className="btn btn--outline btn--sm"
            onClick={() => {
              interfaces.reload();
              if (selectedId !== null) {
                detail.reload();
                samples.reload();
              }
            }}
          >
            Reload interfaces
          </button>
        }
      />

      <section className="panel p-4" aria-label="Interface filters">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <label className="flex flex-col gap-1 sm:col-span-1 lg:col-span-2">
            <span className="mono-label">Agent key (exact, host:port)</span>
            <input
              className="input"
              value={agentKey}
              onChange={(event) => setAgentKey(event.target.value)}
              placeholder="192.168.1.1:161"
              autoComplete="off"
              spellCheck={false}
            />
          </label>
          <label className="flex flex-col gap-1">
            <span className="mono-label">ifIndex</span>
            <input
              className="input"
              value={indexFilter}
              onChange={(event) => setIndexFilter(event.target.value)}
              placeholder="1"
              inputMode="numeric"
              autoComplete="off"
              aria-invalid={!indexValid}
            />
          </label>
          <div className="flex items-end">
            <button
              type="button"
              className="btn btn--ghost"
              onClick={() => {
                setAgentKey("");
                setIndexFilter("");
              }}
              disabled={!agentKey && !indexFilter}
            >
              Clear filters
            </button>
          </div>
        </div>
        <p
          className="mt-2 min-h-5 text-xs"
          role={!indexValid ? "alert" : undefined}
          aria-live="polite"
          style={{ color: !indexValid ? "var(--color-danger)" : undefined }}
        >
          {indexValid ? "" : "ifIndex must be a non-negative whole number."}
        </p>
      </section>

      <div className="grid gap-6 lg:grid-cols-[1.15fr_0.85fr]">
        <section aria-labelledby="interfaces-list-heading">
          <SectionHead id="interfaces-list-heading" title="Discovered interfaces" />
          {interfaces.error ? (
            <ErrorState message={interfaces.error} onRetry={interfaces.reload} />
          ) : interfaces.loading && !interfaces.data ? (
            <LoadingState label="Loading interfaces…" />
          ) : !interfaces.data || interfaces.data.total === 0 ? (
            <EmptyState title="No interfaces recorded yet">
              Interfaces are persisted when SNMP discovery succeeds during a collection pass. Enable API polling (HOMENET_API_POLL_ENABLED=true)
              and configure SNMP (HOMENET_SNMP_*).
            </EmptyState>
          ) : (
            <>
              <div className="hidden sm:block">
                <div className="panel overflow-x-auto">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>ifIndex</th>
                        <th>Interface</th>
                        <th>Agent</th>
                        <th>Type</th>
                        <th>Last seen</th>
                      </tr>
                    </thead>
                    <tbody>
                      {interfaces.data.items.map((item) => (
                        <tr key={item.id} className={selectedId === item.id ? "bg-paper-2" : undefined}>
                          <td className="mono-data text-xs">{item.interface_index}</td>
                          <td className="min-w-[150px]">
                            <button
                              type="button"
                              className="text-left font-medium text-ink hover:text-accent"
                              onClick={() => setSelectedId(item.id)}
                              aria-pressed={selectedId === item.id}
                            >
                              {item.name || item.description || `Interface ${item.interface_index}`}
                            </button>
                            <p className="mono-data text-[11px] text-muted">
                              {item.description || "no description"}
                            </p>
                          </td>
                          <td className="mono-data text-xs">{item.agent_key}</td>
                          <td className="mono-data text-xs">{item.interface_type ?? "—"}</td>
                          <td className="mono-data whitespace-nowrap text-xs">{formatDateTime(item.last_seen)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
              <div className="flex flex-col gap-3 sm:hidden">
                {interfaces.data.items.map((item) => (
                  <article key={item.id} className="panel p-4">
                    <button
                      type="button"
                      className="text-left font-display text-md font-semibold text-ink hover:text-accent"
                      onClick={() => setSelectedId(item.id)}
                    >
                      {item.name || item.description || `Interface ${item.interface_index}`}
                    </button>
                    <p className="mono-data mt-1 text-xs text-muted">
                      ifIndex {item.interface_index} · {item.agent_key}
                    </p>
                    <p className="mono-data mt-1 text-xs text-muted">Last seen {formatDateTime(item.last_seen)}</p>
                  </article>
                ))}
              </div>
              <Pagination
                total={interfaces.data.total}
                limit={interfaces.data.limit}
                offset={interfaces.data.offset}
                onChange={setOffset}
                unit="interfaces"
              />
            </>
          )}
        </section>

        <section aria-labelledby="interface-detail-heading">
          <SectionHead id="interface-detail-heading" title="Interface detail" />
          {selectedId === null ? (
            <EmptyState title="Select an interface">
              Choose an interface from the list to inspect its metadata and persisted interface-scope traffic samples.
            </EmptyState>
          ) : detail.error ? (
            <ErrorState message={detail.error} onRetry={detail.reload} />
          ) : !detail.data ? (
            <LoadingState label="Loading interface…" />
          ) : (
            <div className="flex flex-col gap-4">
              <div className="panel p-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="font-display text-md font-semibold text-ink">
                    {detail.data.name || detail.data.description || `Interface ${detail.data.interface_index}`}
                  </h3>
                  <StatusChip tone="unknown">Scope: interface</StatusChip>
                </div>
                <dl className="mt-4 grid grid-cols-2 gap-4">
                  <KeyValue label="ifIndex" mono>
                    {detail.data.interface_index}
                  </KeyValue>
                  <KeyValue label="Agent key" mono>
                    {detail.data.agent_key}
                  </KeyValue>
                  <KeyValue label="Name" mono>
                    {detail.data.name ?? "—"}
                  </KeyValue>
                  <KeyValue label="Type" mono>
                    {detail.data.interface_type ?? "—"}
                  </KeyValue>
                  <KeyValue label="Description" mono>
                    {detail.data.description ?? "—"}
                  </KeyValue>
                  <KeyValue label="MAC address" mono>
                    {detail.data.mac_address ?? "—"}
                  </KeyValue>
                  <KeyValue label="First seen" mono>
                    {formatDateTime(detail.data.first_seen)}
                  </KeyValue>
                  <KeyValue label="Last seen" mono>
                    {formatDateTime(detail.data.last_seen)}
                  </KeyValue>
                </dl>
              </div>

              <div className="panel p-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="font-display text-md font-semibold text-ink">Interface traffic samples</h3>
                  <span className="mono-label">SNMP IF-MIB · scope: interface</span>
                </div>
                <p className="mt-1 text-xs text-muted">
                  Delta bytes between consecutive counter readings. A rate is shown only when the sample metadata records the elapsed seconds
                  between readings; otherwise it is left blank rather than guessed.
                </p>
                {samples.error ? (
                  <div className="mt-3">
                    <ErrorState message={samples.error} onRetry={samples.reload} />
                  </div>
                ) : samples.loading && !samples.data ? (
                  <LoadingState label="Loading interface samples…" />
                ) : !samples.data || samples.data.total === 0 ? (
                  <p className="mt-3 text-sm text-muted">No interface-scope samples persisted for this interface yet.</p>
                ) : (
                  <div className="mt-3 overflow-x-auto">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Timestamp</th>
                          <th>Dir</th>
                          <th className="text-right">Bytes</th>
                          <th className="text-right">Rate</th>
                          <th>Reliability</th>
                          <th>Coverage</th>
                        </tr>
                      </thead>
                      <tbody>
                        {samples.data.items.map((sample) => (
                          <tr key={sample.id}>
                            <td className="mono-data whitespace-nowrap text-xs">{formatDateTime(sample.timestamp)}</td>
                            <td className="text-xs">{DIRECTION_LABEL[sample.direction] ?? sample.direction}</td>
                            <td className="mono-data whitespace-nowrap text-right text-xs">{formatBytes(sample.bytes)}</td>
                            <td className="mono-data whitespace-nowrap text-right text-xs">
                              {formatRate(sample.bytes, elapsedSeconds(sample))}
                            </td>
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
                )}
                <p className="mt-3 font-mono text-[11px] text-muted">
                  Source: {SOURCE_LABEL.snmp} · Adapter: {asString(samples.data?.items[0]?.adapter ?? "snmp-if-mib")} ·{" "}
                  {selectedFromList ? `ifIndex ${selectedFromList.interface_index}` : `interface #${selectedId}`}
                </p>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

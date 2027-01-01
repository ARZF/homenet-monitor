import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { useApi, useDocumentTitle } from "../api/hooks";
import type {
  DirectionValue,
  IntervalValue,
  MeasurementScope,
  Page,
  ReliabilityValue,
  SourceValue,
  TrafficSampleRead,
  TrafficSummaryResponse,
} from "../api/types";
import { CoverageChip, ReliabilityChip, StatusChip } from "../components/Badges";
import { TrafficSummaryChart } from "../components/Charts";
import { EmptyState, ErrorState, Freshness, LoadingState, PageHead, SectionHead } from "../components/DataState";
import { Pagination } from "../components/Pagination";
import { formatBytes, formatDateTime, formatNumber, isoToLocalInput, localInputToIso } from "../lib/format";
import {
  describeAttributionBasis,
  DIRECTION_LABEL,
  SCOPE_META,
  SOURCE_LABEL,
} from "../lib/ipfix";

type PresetId = "24h" | "7d" | "30d" | "custom";
type ScopeFilter = "all" | MeasurementScope;

const PRESETS: { id: PresetId; label: string; hours: number; interval: IntervalValue }[] = [
  { id: "24h", label: "24 hours", hours: 24, interval: "hour" },
  { id: "7d", label: "7 days", hours: 24 * 7, interval: "day" },
  { id: "30d", label: "30 days", hours: 24 * 30, interval: "day" },
  { id: "custom", label: "Custom range", hours: 24, interval: "hour" },
];

interface Filters {
  preset: PresetId;
  from: string | null;
  to: string | null;
  interval: IntervalValue;
  scope: ScopeFilter;
  source: "" | SourceValue;
  direction: "" | DirectionValue;
  reliability: "" | ReliabilityValue;
  deviceId: string;
  interfaceId: string;
}

function presetRange(preset: Exclude<PresetId, "custom">): { from: string; to: string } {
  const spec = PRESETS.find((item) => item.id === preset) ?? PRESETS[0];
  const to = new Date();
  const from = new Date(to.getTime() - spec.hours * 3600 * 1000);
  return { from: from.toISOString(), to: to.toISOString() };
}

function initialFilters(): Filters {
  const range = presetRange("24h");
  return {
    preset: "24h",
    from: range.from,
    to: range.to,
    interval: "hour",
    scope: "all",
    source: "",
    direction: "",
    reliability: "",
    deviceId: "",
    interfaceId: "",
  };
}

const HISTORY_LIMIT = 20;

export function TrafficPage() {
  useDocumentTitle("Traffic");
  const [filters, setFilters] = useState<Filters>(initialFilters);
  const [offset, setOffset] = useState(0);
  const [customFrom, setCustomFrom] = useState(() => isoToLocalInput(new Date(Date.now() - 24 * 3600 * 1000).toISOString()));
  const [customTo, setCustomTo] = useState(() => isoToLocalInput(new Date().toISOString()));
  const [localError, setLocalError] = useState<string | null>(null);

  useEffect(() => {
    setOffset(0);
  }, [filters]);

  const query = useMemo(
    () => ({
      from: filters.from ?? undefined,
      to: filters.to ?? undefined,
      measurement_scope: filters.scope === "all" ? undefined : filters.scope,
      source: filters.source || undefined,
      direction: filters.direction || undefined,
      reliability: filters.reliability || undefined,
      device_id: filters.deviceId.trim() || undefined,
      interface_id: filters.interfaceId.trim() ? Number(filters.interfaceId.trim()) : undefined,
    }),
    [filters],
  );

  const summary = useApi<TrafficSummaryResponse>("/traffic/summary", {
    ...query,
    interval: filters.interval,
  });
  const history = useApi<Page<TrafficSampleRead>>("/traffic/history", {
    ...query,
    limit: HISTORY_LIMIT,
    offset,
  });

  const selectPreset = (preset: PresetId) => {
    if (preset === "custom") {
      setFilters((current) => ({ ...current, preset: "custom", from: null, to: null }));
      setLocalError(null);
      return;
    }
    const range = presetRange(preset);
    const spec = PRESETS.find((item) => item.id === preset);
    setFilters((current) => ({
      ...current,
      preset,
      from: range.from,
      to: range.to,
      interval: spec?.interval ?? current.interval,
    }));
    setLocalError(null);
  };

  const applyCustom = () => {
    const from = localInputToIso(customFrom);
    const to = localInputToIso(customTo);
    if (!from || !to) {
      setLocalError("Enter both a start and an end date/time.");
      return;
    }
    if (from > to) {
      setLocalError("The start of the range must not be later than the end.");
      return;
    }
    setLocalError(null);
    setFilters((current) => ({ ...current, preset: "custom", from, to }));
  };

  const scopesToShow: MeasurementScope[] =
    filters.scope === "all" ? ["device", "interface"] : [filters.scope];

  const rangeLabel = filters.from && filters.to ? `${formatDateTime(filters.from)} → ${formatDateTime(filters.to)}` : "Default last 24 hours UTC";

  return (
    <div className="flex flex-col gap-6">
      <PageHead
        title="Traffic history"
        lede="Historical traffic by measurement scope. Device traffic (IPFIX) and interface traffic (SNMP) are separate series with separate reliabilities — never summed together."
        meta={<span>Timestamps are UTC · range: {rangeLabel}</span>}
        freshness={<Freshness states={[summary, history]} />}
        actions={
          <button
            type="button"
            className="btn btn--outline btn--sm"
            onClick={() => {
              summary.reload();
              history.reload();
            }}
          >
            Reload traffic
          </button>
        }
      />

      <section className="panel p-4" aria-label="Traffic filters">
        <div className="flex flex-wrap items-center gap-2">
          <span className="mono-label mr-1">Range</span>
          {PRESETS.map((preset) => (
            <button
              key={preset.id}
              type="button"
              className={`btn btn--sm ${filters.preset === preset.id ? "btn--primary" : "btn--outline"}`}
              aria-pressed={filters.preset === preset.id}
              onClick={() => selectPreset(preset.id)}
            >
              {preset.label}
            </button>
          ))}
        </div>

        {filters.preset === "custom" ? (
          <div className="mt-3 grid gap-3 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
            <label className="flex flex-col gap-1">
              <span className="mono-label">From (local time)</span>
              <input
                type="datetime-local"
                className="input"
                value={customFrom}
                onChange={(event) => setCustomFrom(event.target.value)}
                aria-invalid={Boolean(localError)}
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="mono-label">To (local time)</span>
              <input
                type="datetime-local"
                className="input"
                value={customTo}
                onChange={(event) => setCustomTo(event.target.value)}
                aria-invalid={Boolean(localError)}
              />
            </label>
            <button type="button" className="btn btn--primary" onClick={applyCustom}>
              Apply range
            </button>
          </div>
        ) : null}
        <p
          className="mt-2 min-h-5 text-xs"
          role={localError ? "alert" : undefined}
          aria-live="polite"
          style={{ color: localError ? "var(--color-danger)" : undefined }}
        >
          {localError ?? ""}
        </p>

        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <label className="flex flex-col gap-1">
            <span className="mono-label">Measurement scope</span>
            <select
              className="select"
              value={filters.scope}
              onChange={(event) => setFilters((c) => ({ ...c, scope: event.target.value as ScopeFilter }))}
            >
              <option value="all">Both scopes (separate charts)</option>
              <option value="device">Device only (IPFIX)</option>
              <option value="interface">Interface only (SNMP)</option>
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="mono-label">Interval</span>
            <select
              className="select"
              value={filters.interval}
              onChange={(event) => setFilters((c) => ({ ...c, interval: event.target.value as IntervalValue }))}
            >
              <option value="hour">Hour</option>
              <option value="day">Day</option>
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="mono-label">Source</span>
            <select
              className="select"
              value={filters.source}
              onChange={(event) => setFilters((c) => ({ ...c, source: event.target.value as Filters["source"] }))}
            >
              <option value="">Any source</option>
              <option value="snmp">SNMP</option>
              <option value="ipfix">IPFIX</option>
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="mono-label">Reliability</span>
            <select
              className="select"
              value={filters.reliability}
              onChange={(event) => setFilters((c) => ({ ...c, reliability: event.target.value as Filters["reliability"] }))}
            >
              <option value="">Any reliability</option>
              <option value="exact">Exact</option>
              <option value="sampled">Sampled</option>
              <option value="unknown">Unknown</option>
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="mono-label">Direction</span>
            <select
              className="select"
              value={filters.direction}
              onChange={(event) => setFilters((c) => ({ ...c, direction: event.target.value as Filters["direction"] }))}
            >
              <option value="">Any direction</option>
              <option value="in">In (interface)</option>
              <option value="out">Out (interface)</option>
              <option value="upload">Upload (device)</option>
              <option value="download">Download (device)</option>
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="mono-label">Device ID (exact)</span>
            <input
              className="input"
              value={filters.deviceId}
              onChange={(event) => setFilters((c) => ({ ...c, deviceId: event.target.value }))}
              placeholder="mac:aa:bb:cc:dd:ee:ff"
              autoComplete="off"
              spellCheck={false}
            />
          </label>
          <label className="flex flex-col gap-1">
            <span className="mono-label">Interface DB id</span>
            <input
              className="input"
              value={filters.interfaceId}
              onChange={(event) => setFilters((c) => ({ ...c, interfaceId: event.target.value.replace(/[^0-9]/g, "") }))}
              placeholder="1"
              inputMode="numeric"
              autoComplete="off"
            />
          </label>
          <div className="flex items-end">
            <button
              type="button"
              className="btn btn--ghost"
              onClick={() => {
                setFilters(initialFilters());
                setLocalError(null);
              }}
            >
              Reset filters
            </button>
          </div>
        </div>
      </section>

      <section aria-labelledby="summary-heading">
        <SectionHead
          id="summary-heading"
          title="Aggregated traffic"
          note={
            summary.data
              ? `${summary.data.interval} buckets · ${formatDateTime(summary.data.from)} → ${formatDateTime(summary.data.to)}`
              : "Buckets always split by scope, entity, direction, source and reliability."
          }
        />
        {summary.error ? (
          <ErrorState title="Traffic summary could not be loaded" message={summary.error} onRetry={summary.reload} />
        ) : summary.loading && !summary.data ? (
          <LoadingState label="Loading traffic summary…" />
        ) : (
          <div className={`grid gap-4 ${scopesToShow.length > 1 ? "lg:grid-cols-2" : ""}`}>
            {scopesToShow.map((scope) => (
              <div key={scope} className="panel p-5">
                <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
                  <h3 className="font-display text-md font-semibold text-ink">{SCOPE_META[scope].label}</h3>
                  <span className="mono-label">Scope: {scope}</span>
                </div>
                <p className="mb-4 text-xs text-muted">{SCOPE_META[scope].description}</p>
                <TrafficSummaryChart
                  buckets={summary.data?.buckets ?? []}
                  scope={scope}
                  interval={filters.interval}
                />
              </div>
            ))}
          </div>
        )}
        <p className="mt-3 max-w-[72ch] text-xs text-muted">
          Reliability is encoded by opacity and named in each legend: exact counters, sampled estimates and unknown reliability are separate series.
          Coverage is reported per sample and is unknown unless proven.
        </p>
      </section>

      <section aria-labelledby="history-heading">
        <SectionHead
          id="history-heading"
          title="Traffic samples"
          note="Raw persisted samples matching the filters. Missing data is shown as an empty state, never as zero."
        />
        {history.error ? (
          <ErrorState title="Traffic history could not be loaded" message={history.error} onRetry={history.reload} />
        ) : history.loading && !history.data ? (
          <LoadingState label="Loading traffic samples…" />
        ) : !history.data || history.data.total === 0 ? (
          <EmptyState title="No traffic samples match these filters">
            Widen the time range or clear filters. Samples exist only for successful collection passes: interface deltas from SNMP and attributed
            device flows from IPFIX.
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
                      <th>Source</th>
                      <th>Direction</th>
                      <th className="text-right">Bytes</th>
                      <th>Reliability</th>
                      <th>Coverage</th>
                      <th>Attribution</th>
                      <th>Run</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.data.items.map((sample) => (
                      <tr key={sample.id}>
                        <td className="mono-data whitespace-nowrap text-xs">{formatDateTime(sample.timestamp)}</td>
                        <td>
                          <StatusChip tone={sample.measurement_scope === "device" ? "accent" : "unknown"}>
                            {SCOPE_META[sample.measurement_scope].short}
                          </StatusChip>
                        </td>
                        <td className="max-w-[200px] truncate text-xs">
                          {sample.measurement_scope === "device" && sample.device_id ? (
                            <Link to={`/devices/${encodeURIComponent(sample.device_id)}`} className="link">
                              {sample.device_id}
                            </Link>
                          ) : sample.interface_id !== null ? (
                            `interface #${sample.interface_id}`
                          ) : (
                            "—"
                          )}
                        </td>
                        <td className="text-xs">{SOURCE_LABEL[sample.source] ?? sample.source}</td>
                        <td className="text-xs">{DIRECTION_LABEL[sample.direction] ?? sample.direction}</td>
                        <td className="mono-data whitespace-nowrap text-right text-xs">{formatBytes(sample.bytes)}</td>
                        <td>
                          <ReliabilityChip reliability={sample.reliability} />
                        </td>
                        <td>
                          <CoverageChip coverage={sample.coverage} />
                        </td>
                        <td className="text-xs">{describeAttributionBasis(sample.attribution_basis)}</td>
                        <td className="mono-data text-xs">{sample.collection_run_id ?? "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="flex flex-col gap-3 md:hidden">
              {history.data.items.map((sample) => (
                <article key={sample.id} className="panel p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <StatusChip tone={sample.measurement_scope === "device" ? "accent" : "unknown"}>
                      {SCOPE_META[sample.measurement_scope].short}
                    </StatusChip>
                    <span className="mono-data text-xs">{formatBytes(sample.bytes)}</span>
                  </div>
                  <p className="mt-2 break-all text-xs text-ink-2">
                    {sample.measurement_scope === "device" ? sample.device_id ?? "unknown device" : `interface #${sample.interface_id ?? "—"}`}
                  </p>
                  <p className="mono-data mt-1 text-[11px] text-muted">
                    {formatDateTime(sample.timestamp)} · {DIRECTION_LABEL[sample.direction]} · {SOURCE_LABEL[sample.source]}
                  </p>
                  <div className="mt-2 flex flex-wrap gap-2">
                    <ReliabilityChip reliability={sample.reliability} />
                    <CoverageChip coverage={sample.coverage} />
                  </div>
                </article>
              ))}
            </div>

            <Pagination
              total={history.data.total}
              limit={history.data.limit}
              offset={history.data.offset}
              onChange={setOffset}
              unit="samples"
            />
          </>
        )}
        <p className="mt-2 font-mono text-[11px] text-muted">
          {history.data ? `${formatNumber(history.data.total)} samples match · page size ${history.data.limit}` : ""}
        </p>
      </section>
    </div>
  );
}

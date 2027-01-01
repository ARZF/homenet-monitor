import { useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { useApi, useDocumentTitle } from "../api/hooks";
import type {
  DeviceDetail,
  IntervalValue,
  TrafficSampleRead,
  TrafficSummaryResponse,
} from "../api/types";
import { CoverageChip, ReliabilityChip, StatusChip } from "../components/Badges";
import { TrafficSummaryChart } from "../components/Charts";
import { EmptyState, ErrorState, Freshness, KeyValue, LoadingState, Notice, PageHead, SectionHead } from "../components/DataState";
import { formatBytes, formatDateTime, formatNumber, asString } from "../lib/format";
import { describeAttributionBasis, DIRECTION_LABEL, RELIABILITY_META, RELIABILITY_ORDER } from "../lib/ipfix";

const RANGES = [
  { id: "24h", label: "Last 24 hours", hours: 24, interval: "hour" as IntervalValue },
  { id: "7d", label: "Last 7 days", hours: 24 * 7, interval: "day" as IntervalValue },
  { id: "30d", label: "Last 30 days", hours: 24 * 30, interval: "day" as IntervalValue },
];

function confidenceTone(confidence: string | null): "ok" | "warn" | "danger" | "unknown" {
  if (confidence === "high") return "ok";
  if (confidence === "medium") return "warn";
  if (confidence === "low") return "danger";
  return "unknown";
}

export function DeviceDetailPage() {
  const params = useParams();
  const deviceId = decodeURIComponent(params.id ?? "");
  const [rangeId, setRangeId] = useState("24h");
  const range = RANGES.find((item) => item.id === rangeId) ?? RANGES[0];
  const timeRange = useMemo(() => {
    const to = new Date();
    const from = new Date(to.getTime() - range.hours * 3600 * 1000);
    return { from: from.toISOString(), to: to.toISOString() };
  }, [range.hours, rangeId]); // eslint-disable-line react-hooks/exhaustive-deps

  const device = useApi<DeviceDetail>(`/devices/${encodeURIComponent(deviceId)}`);
  useDocumentTitle(device.data?.hostname || deviceId || "Device");

  const summary = useApi<TrafficSummaryResponse>(
    "/traffic/summary",
    {
      device_id: deviceId,
      measurement_scope: "device",
      interval: range.interval,
      from: timeRange.from,
      to: timeRange.to,
    },
    { enabled: Boolean(deviceId) },
  );
  const history = useApi<{ items: TrafficSampleRead[]; total: number; limit: number; offset: number }>(
    "/traffic/history",
    {
      device_id: deviceId,
      measurement_scope: "device",
      limit: 15,
      offset: 0,
      from: timeRange.from,
      to: timeRange.to,
    },
    { enabled: Boolean(deviceId) },
  );

  if (device.error) {
    return (
      <div className="flex flex-col gap-6">
        <PageHead title="Device" />
        <ErrorState title="Device could not be loaded" message={device.error} onRetry={device.reload} />
        <p>
          <Link to="/devices" className="link text-sm">
            ← Back to devices
          </Link>
        </p>
      </div>
    );
  }

  if (!device.data) {
    return (
      <div className="flex flex-col gap-6">
        <PageHead title="Device" />
        <LoadingState label="Loading device…" />
      </div>
    );
  }

  const detail = device.data;
  const conflictingIps = Array.isArray(detail.metadata.conflicting_ips) ? (detail.metadata.conflicting_ips as string[]) : [];
  const sources = Array.isArray(detail.metadata.sources) ? (detail.metadata.sources as string[]) : [];
  const activeIps = new Set(detail.ip_history.filter((period) => period.ended_at === null).map((period) => period.ip_address));

  return (
    <div className="flex flex-col gap-8">
      <p>
        <Link to="/devices" className="link text-sm">
          ← All devices
        </Link>
      </p>

      <PageHead
        title={detail.hostname || detail.mac_address}
        lede="Device identity is anchored on the MAC address. IP addresses are attributes with ownership history, never identity."
        meta={
          <>
            <span className="font-mono">{detail.device_id}</span>
            <span>Online status: unknown</span>
          </>
        }
        actions={
          <button
            type="button"
            className="btn btn--outline btn--sm"
            onClick={() => {
              device.reload();
              summary.reload();
              history.reload();
            }}
          >
            Reload device
          </button>
        }
        freshness={<Freshness states={[device, summary, history]} />}
      />

      {conflictingIps.length > 0 || detail.metadata.ambiguous === true ? (
        <Notice tone="warn" title="Ambiguous IP ownership">
          An IP reported for this device was also reported with another MAC address ({conflictingIps.join(", ") || "see metadata"}). Claims are
          kept separate, never merged and never assigned to an arbitrary device. Traffic attribution for ambiguous IPs is withheld.
        </Notice>
      ) : null}

      <div className="grid gap-4 lg:grid-cols-[1.05fr_0.95fr]">
        <section className="panel p-5" aria-labelledby="identity-heading">
          <h2 id="identity-heading" className="font-display text-md font-semibold text-ink">
            Identity
          </h2>
          <dl className="mt-4 grid grid-cols-2 gap-4">
            <KeyValue label="Device ID" mono>
              {detail.device_id}
            </KeyValue>
            <KeyValue label="MAC address" mono>
              {detail.mac_address}
            </KeyValue>
            <KeyValue label="Hostname">{detail.hostname ?? "—"}</KeyValue>
            <KeyValue label="Vendor">{detail.vendor ?? "—"}</KeyValue>
            <KeyValue label="Identity confidence">
              <StatusChip tone={confidenceTone(detail.identity_confidence)}>
                {detail.identity_confidence ?? "unknown"}
              </StatusChip>
            </KeyValue>
            <KeyValue label="Online status">
              <StatusChip tone="unknown">Unknown</StatusChip>
            </KeyValue>
            <KeyValue label="First seen" mono>
              {formatDateTime(detail.first_seen)}
            </KeyValue>
            <KeyValue label="Last seen" mono>
              {formatDateTime(detail.last_seen)}
            </KeyValue>
            <KeyValue label="Current IP addresses" mono>
              {detail.current_ip_addresses.length ? detail.current_ip_addresses.join(", ") : "—"}
            </KeyValue>
            <KeyValue label="Locally administered MAC">
              {detail.mac_locally_administered ? "Yes (randomized MACs may change)" : "No"}
            </KeyValue>
          </dl>
          <p className="mt-4 text-xs text-muted">
            Online status is never asserted: ARP caches, neighbour tables and leases can be stale. A randomized MAC yields a new device id.
          </p>
        </section>

        <section className="panel p-5" aria-labelledby="metadata-heading">
          <h2 id="metadata-heading" className="font-display text-md font-semibold text-ink">
            Inventory metadata
          </h2>
          <dl className="mt-4 grid grid-cols-2 gap-4">
            <KeyValue label="Sources" mono>
              {sources.length ? sources.join(", ") : "—"}
            </KeyValue>
            <KeyValue label="Ambiguous" mono>
              {detail.metadata.ambiguous === true ? "true" : "false"}
            </KeyValue>
            <KeyValue label="Observation count" mono>
              {asString(detail.metadata.observation_count)}
            </KeyValue>
            <KeyValue label="Discovery timestamp" mono>
              {formatDateTime(asString(detail.metadata.discovery_timestamp, "") || null)}
            </KeyValue>
            <KeyValue label="Conflicting IPs" mono>
              {conflictingIps.length ? conflictingIps.join(", ") : "none"}
            </KeyValue>
            <KeyValue label="Recorded online status" mono>
              {asString(detail.metadata.online_status)}
            </KeyValue>
          </dl>
          <details className="mt-4">
            <summary className="mono-label cursor-pointer">Raw metadata</summary>
            <pre className="mono-data mt-2 overflow-x-auto rounded-sm border border-rule bg-paper-2 p-3 text-xs">
              {JSON.stringify(detail.metadata, null, 2)}
            </pre>
          </details>
        </section>
      </div>

      <section aria-labelledby="ip-history-heading">
        <SectionHead
          id="ip-history-heading"
          title="IP ownership history"
          note="Independent ownership periods (first_seen → last_seen). History is never used to re-assign old traffic to the current owner of an IP."
        />
        {detail.ip_history.length === 0 ? (
          <EmptyState title="No IP history recorded for this device" />
        ) : (
          <div className="panel overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>IP address</th>
                  <th>First seen</th>
                  <th>Last seen</th>
                  <th>Status</th>
                  <th>Source</th>
                  <th>Confidence</th>
                </tr>
              </thead>
              <tbody>
                {detail.ip_history.map((period) => (
                  <tr key={period.id}>
                    <td className="mono-data whitespace-nowrap text-xs">{period.ip_address}</td>
                    <td className="mono-data whitespace-nowrap text-xs">{formatDateTime(period.first_seen)}</td>
                    <td className="mono-data whitespace-nowrap text-xs">{formatDateTime(period.last_seen)}</td>
                    <td>
                      <StatusChip tone={period.ended_at === null ? "accent" : "unknown"}>
                        {period.ended_at === null ? "Active" : `Ended ${formatDateTime(period.ended_at)}`}
                      </StatusChip>
                    </td>
                    <td className="text-xs">{period.source}</td>
                    <td>
                      <StatusChip tone={confidenceTone(period.confidence)}>{period.confidence ?? "unknown"}</StatusChip>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {activeIps.size > 0 ? (
              <p className="border-t border-rule px-3 py-2 font-mono text-[11px] text-muted">
                Active periods: {[...activeIps].join(", ")}
              </p>
            ) : null}
          </div>
        )}
      </section>

      <section aria-labelledby="device-traffic-heading">
        <SectionHead
          id="device-traffic-heading"
          title="Device traffic · IPFIX"
          note="Device-level upload/download samples attributed to this device. Interface traffic from SNMP is a separate measurement and is never split per device."
          action={
            <div className="flex flex-wrap gap-2" role="group" aria-label="Time range">
              {RANGES.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  className={`btn btn--sm ${item.id === rangeId ? "btn--primary" : "btn--outline"}`}
                  aria-pressed={item.id === rangeId}
                  onClick={() => setRangeId(item.id)}
                >
                  {item.label}
                </button>
              ))}
            </div>
          }
        />
        <div className="panel p-5">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <p className="text-sm text-ink-2">
              {range.label} · {range.interval} buckets · scope: device · source: IPFIX
            </p>
            <ul className="flex flex-wrap gap-x-4 gap-y-1">
              {RELIABILITY_ORDER.map((mode) => (
                <li key={mode} className="text-xs text-muted" title={RELIABILITY_META[mode].description}>
                  <span className="font-medium text-ink-2">{RELIABILITY_META[mode].label}</span>: {RELIABILITY_META[mode].description}
                </li>
              ))}
            </ul>
          </div>
          {summary.error ? (
            <ErrorState message={summary.error} onRetry={summary.reload} />
          ) : summary.loading && !summary.data ? (
            <LoadingState label="Loading device traffic…" />
          ) : (
            <TrafficSummaryChart
              buckets={summary.data?.buckets ?? []}
              scope="device"
              interval={range.interval}
            />
          )}
          {summary.data && summary.data.buckets.length === 0 && !summary.error ? (
            <p className="mt-3 text-xs text-muted">
              No device-level samples in this range. Device traffic requires IPFIX to be enabled and flows attributed to this device; unattributed
              or ambiguous flows never become samples. This is not a zero measurement.
            </p>
          ) : null}
        </div>
      </section>

      <section aria-labelledby="device-samples-heading">
        <SectionHead
          id="device-samples-heading"
          title="Device traffic samples"
          note="Raw persisted device-scope samples for the selected range, including reliability and coverage."
        />
        {history.error ? (
          <ErrorState message={history.error} onRetry={history.reload} />
        ) : history.loading && !history.data ? (
          <LoadingState label="Loading samples…" />
        ) : !history.data || history.data.total === 0 ? (
          <EmptyState title="No device-scope samples for this device in this range">
            Samples appear only when a valid IPFIX flow is attributed to this device via the current inventory snapshot.
          </EmptyState>
        ) : (
          <div className="panel overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Direction</th>
                  <th className="text-right">Bytes</th>
                  <th>Reliability</th>
                  <th>Coverage</th>
                  <th>Attribution</th>
                  <th>Adapter</th>
                </tr>
              </thead>
              <tbody>
                {history.data.items.map((sample) => (
                  <tr key={sample.id}>
                    <td className="mono-data whitespace-nowrap text-xs">{formatDateTime(sample.timestamp)}</td>
                    <td className="text-xs">{DIRECTION_LABEL[sample.direction] ?? sample.direction}</td>
                    <td className="mono-data whitespace-nowrap text-right text-xs">{formatBytes(sample.bytes)}</td>
                    <td>
                      <ReliabilityChip reliability={sample.reliability} />
                    </td>
                    <td>
                      <CoverageChip coverage={sample.coverage} />
                    </td>
                    <td className="text-xs">{describeAttributionBasis(sample.attribution_basis)}</td>
                    <td className="mono-data text-xs">{sample.adapter ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="border-t border-rule px-3 py-2 font-mono text-[11px] text-muted">
              Showing {history.data.items.length} of {formatNumber(history.data.total)} samples · coverage is never assumed complete
            </p>
          </div>
        )}
      </section>
    </div>
  );
}

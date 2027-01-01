import { useEffect, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import type {
  IntervalValue,
  MeasurementScope,
  ReliabilityValue,
  TrafficSummaryBucket,
} from "../api/types";
import { formatBytes } from "../lib/format";
import { DIRECTION_LABEL, RELIABILITY_META, RELIABILITY_ORDER, SCOPE_META } from "../lib/ipfix";

function readToken(name: string): string {
  if (typeof window === "undefined") return "";
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function useChartTokens() {
  const [tokens, setTokens] = useState({
    accent: "",
    ink: "",
    muted: "",
    rule: "",
    paper: "",
  });
  useEffect(() => {
    setTokens({
      accent: readToken("--color-accent"),
      ink: readToken("--color-ink"),
      muted: readToken("--color-muted"),
      rule: readToken("--color-rule"),
      paper: readToken("--color-paper"),
    });
  }, []);
  return tokens;
}

const RELIABILITY_OPACITY: Record<ReliabilityValue, number> = {
  exact: 1,
  sampled: 0.55,
  unknown: 0.28,
};

interface SeriesDef {
  key: string;
  name: string;
  direction: string;
  reliability: ReliabilityValue;
  color: "accent" | "ink";
  opacity: number;
}

interface Row {
  label: string;
  fullLabel: string;
  [key: string]: string | number;
}

function bucketLabel(iso: string, interval: IntervalValue): { label: string; fullLabel: string } {
  const date = new Date(iso);
  const pad = (value: number) => value.toString().padStart(2, "0");
  if (interval === "hour") {
    const label = `${pad(date.getUTCHours())}:00`;
    return {
      label,
      fullLabel: `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${label} UTC`,
    };
  }
  const label = `${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())}`;
  return { label, fullLabel: `${date.getUTCFullYear()}-${label} UTC` };
}

function directionOrder(scope: MeasurementScope): string[] {
  return scope === "device" ? ["upload", "download"] : ["in", "out"];
}

/**
 * Stacked bar chart for ONE measurement scope only. Device (IPFIX) and interface (SNMP)
 * buckets are never combined: callers render one chart per scope. Reliability is encoded
 * by opacity AND named in the legend, so exact/sampled/unknown are never conflated.
 */
export function TrafficSummaryChart({
  buckets,
  scope,
  interval,
}: {
  buckets: TrafficSummaryBucket[];
  scope: MeasurementScope;
  interval: IntervalValue;
}) {
  const tokens = useChartTokens();
  const scoped = useMemo(() => buckets.filter((b) => b.measurement_scope === scope), [buckets, scope]);

  const { rows, series } = useMemo(() => {
    const directions = directionOrder(scope);
    const present = new Set<string>();
    const byBucket = new Map<string, Row>();
    for (const bucket of scoped) {
      const { label, fullLabel } = bucketLabel(bucket.bucket_start, interval);
      let row = byBucket.get(bucket.bucket_start);
      if (!row) {
        row = { label, fullLabel };
        byBucket.set(bucket.bucket_start, row);
      }
      const key = `${bucket.direction}__${bucket.reliability}`;
      present.add(key);
      row[key] = (Number(row[key] ?? 0) || 0) + bucket.total_bytes;
    }
    const seriesDefs: SeriesDef[] = [];
    for (const direction of directions) {
      for (const reliability of RELIABILITY_ORDER) {
        const key = `${direction}__${reliability}`;
        if (!present.has(key)) continue;
        seriesDefs.push({
          key,
          name: `${DIRECTION_LABEL[direction as keyof typeof DIRECTION_LABEL] ?? direction} · ${RELIABILITY_META[reliability].label.toLowerCase()}`,
          direction,
          reliability,
          color: direction === directions[0] ? "accent" : "ink",
          opacity: RELIABILITY_OPACITY[reliability],
        });
      }
    }
    const sortedRows = [...byBucket.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([, row]) => row);
    return { rows: sortedRows, series: seriesDefs };
  }, [scoped, interval, scope]);

  const meta = SCOPE_META[scope];

  if (scoped.length === 0 || rows.length === 0) {
    return (
      <div className="flex h-[220px] items-center justify-center rounded-md border border-dashed border-rule-2 px-4 text-center text-sm text-muted">
        No {meta.short.toLowerCase()}-scope traffic buckets in this range.
      </div>
    );
  }

  return (
    <div>
      <div className="h-[240px] w-full" role="img" aria-label={`${meta.label} summary chart`}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={rows} margin={{ top: 8, right: 8, left: 0, bottom: 0 }} barCategoryGap="24%">
            <CartesianGrid stroke={tokens.rule} strokeDasharray="2 4" vertical={false} />
            <XAxis
              dataKey="label"
              tickLine={false}
              axisLine={{ stroke: tokens.rule }}
              tick={{ fill: tokens.muted, fontSize: 11, fontFamily: "var(--font-mono)" }}
              minTickGap={12}
            />
            <YAxis
              tickLine={false}
              axisLine={false}
              width={72}
              tickFormatter={(value: number) => formatBytes(value, 1)}
              tick={{ fill: tokens.muted, fontSize: 11, fontFamily: "var(--font-mono)" }}
            />
            <Tooltip
              cursor={{ fill: tokens.rule, fillOpacity: 0.35 }}
              contentStyle={{
                background: tokens.paper,
                border: `1px solid ${tokens.rule}`,
                borderRadius: "6px",
                fontSize: "12px",
                color: tokens.ink,
              }}
              labelFormatter={(_, payload) => {
                const row = payload?.[0]?.payload as Row | undefined;
                return row?.fullLabel ?? "";
              }}
              formatter={(value: unknown, name: unknown) => [formatBytes(Number(value)), String(name)]}
            />
            {series.map((item) => (
              <Bar
                key={item.key}
                dataKey={item.key}
                name={item.name}
                stackId="traffic"
                fill={item.color === "accent" ? tokens.accent : tokens.ink}
                fillOpacity={item.opacity}
                stroke={item.color === "accent" ? tokens.accent : tokens.ink}
                strokeOpacity={item.opacity}
                strokeWidth={1}
                isAnimationActive={false}
              />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </div>
      <ul className="mt-3 flex flex-wrap gap-x-4 gap-y-2" aria-label="Chart series">
        {series.map((item) => (
          <li key={item.key} className="flex items-center gap-2 text-xs text-ink-2">
            <span
              aria-hidden="true"
              className="inline-block h-2.5 w-2.5 rounded-[2px]"
              style={{
                background: item.color === "accent" ? "var(--color-accent)" : "var(--color-ink)",
                opacity: item.opacity,
              }}
            />
            <span>{item.name}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

import type { ReactNode } from "react";

import type { AsyncState } from "../api/hooks";
import { formatDateTime } from "../lib/format";
import type { Tone } from "../lib/ipfix";

export function LoadingState({ label = "Loading…" }: { label?: string }) {
  return (
    <div className="flex items-center gap-3 py-8 text-sm text-muted" role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

export function ErrorState({
  title = "Could not load this data",
  message,
  onRetry,
}: {
  title?: string;
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="panel flex flex-col gap-3 p-5 sm:flex-row sm:items-start sm:justify-between"
      style={{ borderColor: "color-mix(in oklch, var(--color-danger) 40%, var(--color-rule))" }}
    >
      <div className="min-w-0">
        <p className="mono-label" style={{ color: "var(--color-danger)" }}>
          Request failed
        </p>
        <p className="mt-1 font-medium text-ink">{title}</p>
        <p className="mt-1 max-w-[65ch] text-sm text-ink-2">{message}</p>
      </div>
      {onRetry ? (
        <button type="button" className="btn btn--outline btn--sm shrink-0" onClick={onRetry}>
          Try again
        </button>
      ) : null}
    </div>
  );
}

export function EmptyState({
  title,
  children,
  action,
}: {
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="panel flex flex-col items-start gap-2 border-dashed p-6">
      <p className="font-display text-md font-semibold text-ink">{title}</p>
      {children ? <div className="max-w-[65ch] text-sm text-ink-2">{children}</div> : null}
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  );
}

export function Notice({
  tone = "unknown",
  title,
  children,
}: {
  tone?: Tone;
  title: string;
  children?: ReactNode;
}) {
  const colors: Record<Tone, { fg: string; bg: string }> = {
    ok: { fg: "var(--color-ok)", bg: "var(--color-ok-soft)" },
    warn: { fg: "var(--color-warn)", bg: "var(--color-warn-soft)" },
    danger: { fg: "var(--color-danger)", bg: "var(--color-danger-soft)" },
    unknown: { fg: "var(--color-unknown)", bg: "var(--color-unknown-soft)" },
    accent: { fg: "var(--color-accent)", bg: "var(--color-accent-soft)" },
  };
  const { fg, bg } = colors[tone];
  return (
    <div
      className="flex flex-col gap-1 rounded-md border p-4"
      style={{ background: bg, borderColor: "color-mix(in oklch, currentColor 20%, var(--color-rule))", color: "var(--color-ink-2)" }}
    >
      <p className="mono-label" style={{ color: fg }}>
        {title}
      </p>
      {children ? <div className="max-w-[75ch] text-sm">{children}</div> : null}
    </div>
  );
}

export function KeyValue({
  label,
  children,
  mono = false,
}: {
  label: string;
  children: ReactNode;
  mono?: boolean;
}) {
  return (
    <div className="min-w-0">
      <dt className="mono-label">{label}</dt>
      <dd className={`mt-0.5 break-words text-sm text-ink ${mono ? "mono-data" : ""}`}>{children}</dd>
    </div>
  );
}

export function Freshness({
  states,
  note = "Collected periodically — not a live stream.",
}: {
  states: AsyncState<unknown>[];
  note?: string;
}) {
  const latest = states.reduce<number | null>(
    (acc, state) =>
      state.lastUpdatedAt !== null && (acc === null || state.lastUpdatedAt > acc)
        ? state.lastUpdatedAt
        : acc,
    null,
  );
  const anyLoading = states.some((state) => state.loading);
  const anyError = states.some((state) => state.error);
  return (
    <p
      className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] leading-relaxed text-muted"
      role="status"
      aria-live="polite"
    >
      <span>{latest !== null ? `Data loaded ${formatDateTime(new Date(latest).toISOString())}` : "Data not loaded yet"}</span>
      {anyLoading ? <span>Updating…</span> : null}
      {anyError && !anyLoading ? (
        <span style={{ color: "var(--color-danger)" }}>Last refresh failed</span>
      ) : null}
      <span>{note}</span>
    </p>
  );
}

export function PageHead({
  title,
  lede,
  meta,
  actions,
  freshness,
}: {
  title: string;
  lede?: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
  freshness?: ReactNode;
}) {
  return (
    <header className="flex flex-col gap-4 border-b border-rule pb-5 sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0">
        <h1 className="font-display text-3xl font-semibold text-ink">{title}</h1>
        {lede ? <p className="mt-2 max-w-[65ch] text-sm text-ink-2">{lede}</p> : null}
        {meta ? <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted">{meta}</div> : null}
        {freshness ? <div className="mt-2">{freshness}</div> : null}
      </div>
      {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div> : null}
    </header>
  );
}

export function SectionHead({
  title,
  note,
  id,
  action,
}: {
  title: string;
  note?: ReactNode;
  id?: string;
  action?: ReactNode;
}) {
  return (
    <div className="mb-4 flex flex-wrap items-end justify-between gap-x-6 gap-y-2">
      <div className="min-w-0">
        <h2 id={id} className="font-display text-lg font-semibold text-ink">
          {title}
        </h2>
        {note ? <p className="mt-1 max-w-[75ch] text-sm text-muted">{note}</p> : null}
      </div>
      {action ? <div className="shrink-0">{action}</div> : null}
    </div>
  );
}

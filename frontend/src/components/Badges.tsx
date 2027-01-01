import type { ReactNode } from "react";

import type { CoverageValue, ReliabilityValue } from "../api/types";
import { COVERAGE_META, RELIABILITY_META, type Tone } from "../lib/ipfix";

export function StatusChip({ tone, children }: { tone: Tone; children: ReactNode }) {
  return <span className={`chip chip--${tone}`}>{children}</span>;
}

export function ReliabilityChip({ reliability }: { reliability: ReliabilityValue }) {
  const meta = RELIABILITY_META[reliability] ?? RELIABILITY_META.unknown;
  return (
    <span className={`chip chip--${meta.tone}`} title={meta.description}>
      {meta.label}
    </span>
  );
}

export function CoverageChip({ coverage }: { coverage: CoverageValue }) {
  const meta = COVERAGE_META[coverage] ?? COVERAGE_META.unknown;
  return (
    <span className={`chip chip--${coverage === "unknown" ? "unknown" : coverage === "partial" ? "warn" : "ok"}`} title={meta.description}>
      {meta.label}
    </span>
  );
}

export function BooleanChip({
  value,
  trueLabel = "Yes",
  falseLabel = "No",
  trueTone = "ok",
  falseTone = "unknown",
}: {
  value: boolean | null | undefined;
  trueLabel?: string;
  falseLabel?: string;
  trueTone?: Tone;
  falseTone?: Tone;
}) {
  if (value === null || value === undefined) {
    return <StatusChip tone="unknown">Unknown</StatusChip>;
  }
  return <StatusChip tone={value ? trueTone : falseTone}>{value ? trueLabel : falseLabel}</StatusChip>;
}

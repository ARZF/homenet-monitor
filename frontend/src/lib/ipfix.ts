import type {
  CoverageValue,
  DirectionValue,
  IpfixDiagnosticView,
  IpfixInventorySummary,
  IpfixLiveStatus,
  MeasurementScope,
  ReliabilityValue,
  SourceValue,
} from "../api/types";

export type Tone = "ok" | "warn" | "danger" | "unknown" | "accent";

export interface IpfixStateMeta {
  label: string;
  tone: Tone;
  summary: string;
  explanation: string;
}

/**
 * Live IPFIX runtime states from GET /api/v1/adapters/ipfix/status.
 * `status` is always the live state of this process; persisted rows are history only.
 */
export const IPFIX_STATE_META: Record<IpfixLiveStatus, IpfixStateMeta> = {
  disabled: {
    label: "Disabled",
    tone: "unknown",
    summary: "IPFIX is disabled in the current configuration.",
    explanation: "No receiver is started and no per-device traffic is collected. Interface traffic via SNMP is independent of this setting.",
  },
  configuration_error: {
    label: "Configuration error",
    tone: "danger",
    summary: "IPFIX is enabled but the configuration is invalid.",
    explanation: "The receiver cannot start until the named configuration variable is fixed.",
  },
  configured_not_started: {
    label: "Configured, not started",
    tone: "warn",
    summary: "IPFIX is enabled in configuration, but the receiver has not started.",
    explanation: "With API polling disabled the receiver is intentionally not started. Enable HOMENET_API_POLL_ENABLED to run it.",
  },
  receiver_unavailable: {
    label: "Receiver unavailable",
    tone: "danger",
    summary: "The receiver is expected to run but is unavailable or failed.",
    explanation: "Check last_error for the startup or health failure (for example the UDP port is in use).",
  },
  listening_no_traffic: {
    label: "Listening, no traffic",
    tone: "accent",
    summary: "The receiver is listening and healthy, but no valid, processable Flow Record has arrived yet.",
    explanation: "Check the exporter target, allowed exporters and local subnets. Ignored flows are counted below.",
  },
  traffic_observed: {
    label: "Traffic observed",
    tone: "ok",
    summary: "The receiver is healthy and at least one valid, processable Flow Record has been received.",
    explanation: "Per-device samples are attributed using the current inventory snapshot; attribution can still be unknown or ambiguous.",
  },
  unknown: {
    label: "Unknown",
    tone: "unknown",
    summary: "The exact live IPFIX state cannot be determined.",
    explanation: "The runtime probe could not establish a reliable state; no guess is made.",
  },
};

export function describeIpfixState(status: string | null | undefined): IpfixStateMeta {
  if (status && status in IPFIX_STATE_META) return IPFIX_STATE_META[status as IpfixLiveStatus];
  return IPFIX_STATE_META.unknown;
}

export const RELIABILITY_META: Record<ReliabilityValue, { label: string; description: string; tone: Tone }> = {
  exact: {
    label: "Exact",
    description: "Counters were explicitly known not to be sampled. Not ISP-billed usage and not proof of complete capture.",
    tone: "ok",
  },
  sampled: {
    label: "Sampled",
    description: "A sampled estimate (sampling was indicated in the flow record or options data).",
    tone: "warn",
  },
  unknown: {
    label: "Unknown reliability",
    description: "No sampling information was present. Absence of sampling evidence is not proof of unsampled export.",
    tone: "unknown",
  },
};

export const COVERAGE_META: Record<CoverageValue, { label: string; description: string }> = {
  complete: { label: "Complete", description: "The source proved completeness for this sample." },
  partial: { label: "Partial", description: "The sample covers only part of the traffic." },
  unknown: { label: "Unknown coverage", description: "Completeness cannot be established from the receiver or SNMP alone." },
};

export const SCOPE_META: Record<MeasurementScope, { label: string; short: string; description: string }> = {
  interface: {
    label: "Interface traffic (SNMP IF-MIB)",
    short: "Interface",
    description: "Per-interface counters from the router. Interface-level measurements are never divided among devices.",
  },
  device: {
    label: "Device traffic (IPFIX)",
    short: "Device",
    description: "Per-device flow samples attributed to inventory devices. Never added to interface measurements.",
  },
};

export const DIRECTION_LABEL: Record<DirectionValue, string> = {
  in: "In",
  out: "Out",
  upload: "Upload",
  download: "Download",
};

export const SOURCE_LABEL: Record<SourceValue, string> = {
  snmp: "SNMP",
  ipfix: "IPFIX",
};

export function describePersistedStatus(status: string | null | undefined): string {
  if (!status) return "No persisted status";
  const labels: Record<string, string> = {
    disabled: "Disabled",
    configuration_error: "Configuration error",
    receiver_unavailable: "Receiver unavailable",
    receiver_healthy_no_attributable_traffic: "Healthy, no attributable traffic",
    traffic_observed_unknown_reliability: "Traffic observed (unknown reliability)",
    traffic_observed_sampled: "Traffic observed (sampled)",
    traffic_observed_exact: "Traffic observed (exact)",
    traffic_observed_mixed_reliability: "Traffic observed (mixed reliability)",
  };
  return labels[status] ?? status;
}

export function describeSnmpStatus(status: string | null | undefined): string {
  if (!status) return "No status";
  const labels: Record<string, string> = {
    ok: "OK",
    unsupported_oid: "Agent answered, OID unsupported",
    timeout: "Timeout",
    authentication_failed: "Authentication failed",
    unsupported_version: "Unsupported version",
    protocol_error: "Protocol error",
    network_error: "Network error",
    not_configured: "Not configured",
    unavailable: "Unavailable",
  };
  return labels[status] ?? status;
}

export function describeCollectionRunStatus(status: string | null | undefined): string {
  if (status === "success") return "Success";
  if (status === "partial") return "Partial";
  if (status === "error") return "Error";
  return status ?? "No runs";
}

export function describeAttributionBasis(basis: string | null | undefined): string {
  if (!basis) return "—";
  const labels: Record<string, string> = {
    pre_nat_lan_flow: "Pre-NAT LAN flow (IP-based)",
    router_conntrack: "Router conntrack",
    host_conntrack: "Host conntrack",
    vendor_counter: "Vendor per-client counter",
  };
  return labels[basis] ?? basis;
}

export function diagnosticSummary(item: IpfixDiagnosticView): string {
  const parts: string[] = [];
  if (item.exporter_address) {
    parts.push(item.exporter_port ? `${item.exporter_address}:${item.exporter_port}` : item.exporter_address);
  }
  if (item.observation_domain_id !== null && item.observation_domain_id !== undefined) {
    parts.push(`ODID ${item.observation_domain_id}`);
  }
  if (item.template_id !== null && item.template_id !== undefined) {
    parts.push(`template ${item.template_id}`);
  }
  if (item.sequence_number !== null && item.sequence_number !== undefined) {
    parts.push(`seq ${item.sequence_number}`);
  }
  if (item.missing_records !== null && item.missing_records !== undefined) {
    parts.push(`missing ${item.missing_records}`);
  }
  return parts.join(" · ");
}

export function inventoryLimitation(inventory: IpfixInventorySummary): string {
  return inventory.attribution_limitation;
}

export function reliabilitySortKey(value: ReliabilityValue): number {
  return { exact: 0, sampled: 1, unknown: 2 }[value] ?? 3;
}

export const RELIABILITY_ORDER: ReliabilityValue[] = ["exact", "sampled", "unknown"];

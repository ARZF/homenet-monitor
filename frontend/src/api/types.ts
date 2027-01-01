/** Typed mirrors of the FastAPI Pydantic response schemas (backend/app/schemas). */

export type MeasurementScope = "interface" | "device";
export type SourceValue = "snmp" | "ipfix";
export type ReliabilityValue = "exact" | "sampled" | "unknown";
export type DirectionValue = "in" | "out" | "upload" | "download";
export type IntervalValue = "hour" | "day";
export type CoverageValue = "complete" | "partial" | "unknown";
export type DeviceTrafficSourceValue =
  | "ipfix"
  | "netflow_v9"
  | "sflow"
  | "openwrt_nlbwmon"
  | "gateway_conntrack"
  | "host_conntrack"
  | "vendor_api";
export type AttributionBasisValue =
  | "pre_nat_lan_flow"
  | "router_conntrack"
  | "host_conntrack"
  | "vendor_counter";
export type DeviceIdentityBasisValue = "mac" | "ip";

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface DatabaseStatus {
  status: "ok" | "error";
  path: string;
  detail: string | null;
}

export interface PollingStatus {
  enabled: boolean;
  running: boolean;
  interval_seconds: number;
  last_attempt_at: string | null;
  last_success_at: string | null;
  last_error: string | null;
}

export interface CollectionRunRead {
  id: number;
  started_at: string;
  finished_at: string;
  status: "success" | "partial" | "error";
  complete: boolean;
  snmp_status: string | null;
  ipfix_status: string | null;
  trigger: string;
  warnings: unknown[];
  errors: unknown[];
}

export interface AdapterStatusRead {
  adapter_name: string;
  source: SourceValue;
  enabled: boolean;
  configured: boolean;
  healthy: boolean;
  status: string | null;
  capabilities: Record<string, unknown>;
  config: Record<string, unknown>;
  last_error: string | null;
  last_checked_at: string | null;
  last_success_at: string | null;
  status_source: "persisted";
}

export interface StatusResponse {
  status: "ok" | "degraded";
  database: DatabaseStatus;
  polling: PollingStatus;
  last_collection_run: CollectionRunRead | null;
  adapters: AdapterStatusRead[];
  last_persistence_error: string | null;
}

export interface DeviceRead {
  id: number;
  device_id: string;
  mac_address: string;
  hostname: string | null;
  vendor: string | null;
  first_seen: string;
  last_seen: string | null;
  identity_confidence: string | null;
  mac_locally_administered: boolean;
  metadata: Record<string, unknown>;
  current_ip_addresses: string[];
}

export interface DeviceIpHistoryRead {
  id: number;
  device_id: string;
  ip_address: string;
  first_seen: string;
  last_seen: string;
  ended_at: string | null;
  source: string;
  confidence: string | null;
}

export interface DeviceDetail extends DeviceRead {
  ip_history: DeviceIpHistoryRead[];
}

export interface InterfaceRead {
  id: number;
  agent_key: string;
  interface_index: number;
  name: string | null;
  description: string | null;
  mac_address: string | null;
  interface_type: number | null;
  first_seen: string;
  last_seen: string;
}

export interface TrafficSampleRead {
  id: number;
  timestamp: string;
  measurement_scope: MeasurementScope;
  device_id: string | null;
  interface_id: number | null;
  source: SourceValue;
  direction: DirectionValue;
  bytes: number;
  reliability: ReliabilityValue;
  confidence: string | null;
  coverage: CoverageValue;
  attribution_basis: string | null;
  adapter: string | null;
  metadata: Record<string, unknown>;
  collection_run_id: number | null;
}

export interface TrafficSummaryBucket {
  bucket_start: string;
  bucket_end: string;
  measurement_scope: MeasurementScope;
  device_id: string | null;
  interface_id: number | null;
  direction: DirectionValue;
  source: SourceValue;
  reliability: ReliabilityValue;
  total_bytes: number;
}

export interface TrafficSummaryResponse {
  from: string;
  to: string;
  interval: IntervalValue;
  buckets: TrafficSummaryBucket[];
}

export interface IpfixConfigView {
  enabled: boolean;
  bind_host: string | null;
  bind_port: number | null;
  local_subnets: string[];
  router_addresses: string[];
  allowed_exporters: string[];
  template_lifetime_seconds: number | null;
  collection_interval_seconds: number | null;
  inventory_refresh_seconds: number | null;
  max_datagram_bytes: number | null;
  max_exporters: number | null;
  max_templates_per_exporter: number | null;
  duplicate_window: number | null;
}

export interface PerDeviceTrafficCapabilities {
  adapter?: string | null;
  measurement_scope?: "device";
  configured?: boolean;
  per_device_traffic?: boolean;
  supported_sources?: DeviceTrafficSourceValue[];
  supported_directions?: ("upload" | "download")[];
  reliability_modes?: ReliabilityValue[];
  separates_lan_local_traffic?: boolean;
  identity_basis?: DeviceIdentityBasisValue | null;
}

export interface IpfixDiagnosticView {
  code: string;
  detail: string;
  exporter_address: string | null;
  exporter_port: number | null;
  observation_domain_id: number | null;
  template_id: number | null;
  sequence_number: number | null;
  missing_records: number | null;
}

export interface IpfixInventorySummary {
  device_count: number;
  collected_at: string | null;
  refresh_interval_seconds: number | null;
  refresh_due: boolean;
  refreshed_this_pass: boolean;
  truncated: boolean;
  source_error_count: number;
  error: string | null;
  attribution_limitation: string;
}

export interface IpfixPersistedStatus {
  status: string | null;
  enabled: boolean | null;
  configured: boolean | null;
  healthy: boolean | null;
  last_error: string | null;
  diagnostics: IpfixDiagnosticView[];
  last_checked_at: string | null;
  last_success_at: string | null;
  collection_run_id: number | null;
  collection_run_at: string | null;
  note: string;
}

export type IpfixLiveStatus =
  | "disabled"
  | "configuration_error"
  | "configured_not_started"
  | "receiver_unavailable"
  | "listening_no_traffic"
  | "traffic_observed"
  | "unknown";

export interface IpfixAdapterStatusResponse {
  status: IpfixLiveStatus | string;
  config_state: string;
  runtime_state: string;
  enabled: boolean;
  configured: boolean;
  healthy: boolean;
  traffic_observed: boolean | null;
  capabilities: PerDeviceTrafficCapabilities;
  config: IpfixConfigView | null;
  diagnostics: IpfixDiagnosticView[];
  ignored_flow_counts: Record<string, number>;
  inventory: IpfixInventorySummary;
  last_error: string | null;
  last_persisted: IpfixPersistedStatus | null;
}

export interface ApiErrorBody {
  detail?: unknown;
}

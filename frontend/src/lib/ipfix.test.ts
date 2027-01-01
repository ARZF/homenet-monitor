import { describe, expect, it } from "vitest";

import {
  COVERAGE_META,
  describeIpfixState,
  describePersistedStatus,
  describeSnmpStatus,
  IPFIX_STATE_META,
  RELIABILITY_META,
  SCOPE_META,
} from "./ipfix";

describe("IPFIX live state mapping", () => {
  it("covers the five required live states with distinct labels and tones", () => {
    const required = [
      "disabled",
      "configured_not_started",
      "receiver_unavailable",
      "listening_no_traffic",
      "traffic_observed",
    ] as const;
    const labels = required.map((state) => describeIpfixState(state).label);
    expect(new Set(labels).size).toBe(required.length);
    expect(describeIpfixState("disabled").label).toBe("Disabled");
    expect(describeIpfixState("configured_not_started").label).toBe("Configured, not started");
    expect(describeIpfixState("receiver_unavailable").label).toBe("Receiver unavailable");
    expect(describeIpfixState("listening_no_traffic").label).toBe("Listening, no traffic");
    expect(describeIpfixState("traffic_observed").label).toBe("Traffic observed");
    for (const state of required) {
      expect(describeIpfixState(state).summary.length).toBeGreaterThan(10);
    }
  });

  it("falls back to unknown instead of guessing", () => {
    expect(describeIpfixState("something_new").label).toBe(IPFIX_STATE_META.unknown.label);
    expect(describeIpfixState(null).tone).toBe("unknown");
  });
});

describe("reliability and coverage vocabulary", () => {
  it("keeps exact, sampled and unknown reliability distinct", () => {
    expect(RELIABILITY_META.exact.label).toBe("Exact");
    expect(RELIABILITY_META.sampled.label).toBe("Sampled");
    expect(RELIABILITY_META.unknown.label).toBe("Unknown reliability");
    expect(new Set([RELIABILITY_META.exact.tone, RELIABILITY_META.sampled.tone, RELIABILITY_META.unknown.tone]).size).toBe(3);
  });

  it("describes coverage and scopes without conflating them", () => {
    expect(COVERAGE_META.unknown.label).toBe("Unknown coverage");
    expect(SCOPE_META.device.short).toBe("Device");
    expect(SCOPE_META.interface.short).toBe("Interface");
    expect(SCOPE_META.device.description).toContain("Never added");
  });
});

describe("persisted and SNMP status labels", () => {
  it("labels persisted collection statuses as historical", () => {
    expect(describePersistedStatus("traffic_observed_exact")).toBe("Traffic observed (exact)");
    expect(describePersistedStatus("disabled")).toBe("Disabled");
    expect(describePersistedStatus(null)).toBe("No persisted status");
  });

  it("labels SNMP statuses", () => {
    expect(describeSnmpStatus("ok")).toBe("OK");
    expect(describeSnmpStatus("timeout")).toBe("Timeout");
  });
});

import { describe, expect, it } from "vitest";

import {
  asString,
  formatBytes,
  formatDateTime,
  formatDuration,
  formatNumber,
  formatRate,
  isoToLocalInput,
  localInputToIso,
} from "./format";

describe("formatBytes", () => {
  it("returns 0 B for zero and an em dash for missing values", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(null)).toBe("—");
    expect(formatBytes(undefined)).toBe("—");
  });

  it("uses binary units with one decimal for larger values", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1024)).toBe("1.0 KB");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(1024 * 1024 * 2.25)).toBe("2.3 MB");
  });
});

describe("formatRate", () => {
  it("computes bytes per second only when elapsed seconds are positive", () => {
    expect(formatRate(1000, 10)).toBe("100 B/s");
    expect(formatRate(2048, 2)).toBe("1.0 KB/s");
    expect(formatRate(1000, 0)).toBe("—");
    expect(formatRate(1000, null)).toBe("—");
    expect(formatRate(1000, undefined)).toBe("—");
  });
});

describe("formatDuration", () => {
  it("formats seconds, minutes, hours and days", () => {
    expect(formatDuration(5)).toBe("5.0 s");
    expect(formatDuration(90)).toBe("1m 30s");
    expect(formatDuration(3600)).toBe("1h 0m");
    expect(formatDuration(90000)).toBe("1d 1h");
    expect(formatDuration(null)).toBe("—");
  });
});

describe("date formatting", () => {
  it("formats UTC timestamps precisely", () => {
    expect(formatDateTime("2026-01-01T12:00:05Z")).toBe("2026-01-01 12:00:05 UTC");
    expect(formatDateTime(null)).toBe("—");
    expect(formatDateTime("not-a-date")).toBe("—");
  });

  it("round-trips datetime-local input through UTC ISO", () => {
    const iso = "2026-01-01T12:00:00.000Z";
    const local = isoToLocalInput(iso);
    expect(localInputToIso(local)).toBe(iso);
    expect(localInputToIso("")).toBeNull();
  });
});

describe("misc helpers", () => {
  it("never invents values for missing data", () => {
    expect(formatNumber(null)).toBe("—");
    expect(asString(undefined)).toBe("—");
    expect(asString(0)).toBe("0");
  });
});

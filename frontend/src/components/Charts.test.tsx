import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import type { TrafficSummaryBucket } from "../api/types";
import { TrafficSummaryChart } from "./Charts";

const deviceBucket: TrafficSummaryBucket = {
  bucket_start: "2026-01-01T12:00:00Z",
  bucket_end: "2026-01-01T13:00:00Z",
  measurement_scope: "device",
  device_id: "mac:aa:bb:cc:dd:ee:01",
  interface_id: null,
  direction: "upload",
  source: "ipfix",
  reliability: "exact",
  total_bytes: 1000,
};

const interfaceBucket: TrafficSummaryBucket = {
  bucket_start: "2026-01-01T12:00:00Z",
  bucket_end: "2026-01-01T13:00:00Z",
  measurement_scope: "interface",
  device_id: null,
  interface_id: 1,
  direction: "in",
  source: "snmp",
  reliability: "exact",
  total_bytes: 5000,
};

describe("TrafficSummaryChart", () => {
  it("shows an empty state instead of zeros when the scope has no buckets", () => {
    render(<TrafficSummaryChart buckets={[]} scope="device" interval="hour" />);
    expect(screen.getByText("No device-scope traffic buckets in this range.")).toBeInTheDocument();
  });

  it("never mixes interface buckets into a device chart", () => {
    render(<TrafficSummaryChart buckets={[interfaceBucket]} scope="device" interval="hour" />);
    expect(screen.getByText("No device-scope traffic buckets in this range.")).toBeInTheDocument();
  });

  it("names reliability in the legend so exact/sampled/unknown are not conflated", () => {
    const sampled: TrafficSummaryBucket = {
      ...deviceBucket,
      direction: "download",
      reliability: "sampled",
      total_bytes: 400,
    };
    render(<TrafficSummaryChart buckets={[deviceBucket, sampled]} scope="device" interval="hour" />);
    expect(screen.getByRole("img", { name: "Device traffic (IPFIX) summary chart" })).toBeInTheDocument();
    expect(screen.getByText("Upload · exact")).toBeInTheDocument();
    expect(screen.getByText("Download · sampled")).toBeInTheDocument();
  });
});

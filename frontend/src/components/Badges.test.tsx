import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { BooleanChip, CoverageChip, ReliabilityChip, StatusChip } from "./Badges";

describe("Badges", () => {
  it("labels exact, sampled and unknown reliability distinctly", () => {
    render(
      <div>
        <ReliabilityChip reliability="exact" />
        <ReliabilityChip reliability="sampled" />
        <ReliabilityChip reliability="unknown" />
      </div>,
    );
    expect(screen.getByText("Exact")).toBeInTheDocument();
    expect(screen.getByText("Sampled")).toBeInTheDocument();
    expect(screen.getByText("Unknown reliability")).toBeInTheDocument();
  });

  it("labels coverage and never implies completeness for unknown", () => {
    render(<CoverageChip coverage="unknown" />);
    expect(screen.getByText("Unknown coverage")).toBeInTheDocument();
  });

  it("renders unknown booleans as Unknown instead of false", () => {
    render(<BooleanChip value={null} />);
    expect(screen.getByText("Unknown")).toBeInTheDocument();
  });

  it("applies the tone class for status chips", () => {
    render(<StatusChip tone="warn">Degraded</StatusChip>);
    const chip = screen.getByText("Degraded");
    expect(chip).toHaveClass("chip", "chip--warn");
  });
});

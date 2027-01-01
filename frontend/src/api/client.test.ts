import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError, apiGet, buildQuery } from "./client";

describe("buildQuery", () => {
  it("drops empty values and encodes parameters", () => {
    expect(buildQuery({ limit: 50, offset: 0, ip_address: undefined, hostname: "", q: "a b" })).toBe(
      "?limit=50&offset=0&q=a+b",
    );
    expect(buildQuery({})).toBe("");
  });
});

describe("apiGet", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("parses JSON on success", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ status: "ok" }), { status: 200, headers: { "Content-Type": "application/json" } }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const result = await apiGet<{ status: string }>("/status");
    expect(result.status).toBe("ok");
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/status", expect.any(Object));
  });

  it("turns a 503 into an unavailable ApiError with the backend detail", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(new Response(JSON.stringify({ detail: "database unavailable" }), { status: 503 })),
    );
    await expect(apiGet("/devices")).rejects.toMatchObject({
      status: 503,
      detail: "database unavailable",
      unavailable: true,
    });
  });

  it("formats FastAPI 422 validation details", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({ detail: [{ loc: ["query", "from"], msg: "Input should be a valid datetime" }] }),
          { status: 422 },
        ),
      ),
    );
    const error = await apiGet("/traffic/history").catch((err: unknown) => err);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).detail).toContain("from: Input should be a valid datetime");
    expect((error as ApiError).status).toBe(422);
  });

  it("reports an unreachable API without leaking low-level errors", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    await expect(apiGet("/status")).rejects.toMatchObject({
      status: 0,
      detail: "The API is unreachable. Check that the backend is running.",
    });
  });
});

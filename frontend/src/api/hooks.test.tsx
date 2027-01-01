import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { requestGlobalRefresh, useApi } from "./hooks";

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

describe("useApi", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("records lastUpdatedAt after a successful load and reloads on the global refresh event", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ n: 1 }))
      .mockResolvedValueOnce(jsonResponse({ n: 2 }));
    vi.stubGlobal("fetch", fetchMock);

    const { result } = renderHook(() => useApi<{ n: number }>("/x"));
    expect(result.current.lastUpdatedAt).toBeNull();
    await waitFor(() => expect(result.current.data).toEqual({ n: 1 }));
    expect(result.current.lastUpdatedAt).not.toBeNull();
    expect(result.current.error).toBeNull();

    act(() => requestGlobalRefresh());
    await waitFor(() => expect(result.current.data).toEqual({ n: 2 }));
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("aborts the previous request so a stale slow response cannot overwrite a newer one", async () => {
    let resolveFirst: (response: Response) => void = () => {};
    let firstSignal: AbortSignal | undefined;
    const fetchMock = vi
      .fn()
      .mockImplementationOnce((_url: string, init?: RequestInit) => {
        firstSignal = init?.signal as AbortSignal;
        return new Promise<Response>((resolve) => {
          resolveFirst = resolve;
        });
      })
      .mockResolvedValueOnce(jsonResponse({ n: 2 }));
    vi.stubGlobal("fetch", fetchMock);

    const { result } = renderHook(() => useApi<{ n: number }>("/x"));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));

    act(() => result.current.reload());
    await waitFor(() => expect(result.current.data).toEqual({ n: 2 }));
    expect(firstSignal?.aborted).toBe(true);

    // The stale response arrives late and must be ignored.
    resolveFirst(jsonResponse({ n: 1 }));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(result.current.data).toEqual({ n: 2 });
  });

  it("surfaces API errors without leaving loading stuck, then recovers on reload", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ detail: "database unavailable" }), { status: 503 }))
      .mockResolvedValueOnce(jsonResponse({ ok: true }));
    vi.stubGlobal("fetch", fetchMock);

    const { result } = renderHook(() => useApi<{ ok: boolean }>("/x"));
    await waitFor(() => expect(result.current.error).toBe("database unavailable"));
    expect(result.current.loading).toBe(false);
    expect(result.current.data).toBeNull();
    expect(result.current.lastUpdatedAt).toBeNull();

    act(() => result.current.reload());
    await waitFor(() => expect(result.current.data).toEqual({ ok: true }));
    expect(result.current.error).toBeNull();
    expect(result.current.lastUpdatedAt).not.toBeNull();
  });

  it("does not request when disabled", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    const { result } = renderHook(() => useApi("/x", {}, { enabled: false }));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(fetchMock).not.toHaveBeenCalled();
    expect(result.current.loading).toBe(false);
  });
});

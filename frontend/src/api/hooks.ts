import { useCallback, useEffect, useRef, useState } from "react";

import { apiGet, isAbortError, type QueryValue } from "./client";

/** Window event dispatched by the command palette / global refresh affordance. */
export const REFRESH_EVENT = "homenet:refresh";

export interface AsyncState<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  /** Client timestamp (epoch ms) of the last successful response, or null. */
  lastUpdatedAt: number | null;
  reload: () => void;
}

/**
 * Fetch a GET endpoint whenever its params change. A new request always aborts the
 * previous one (including manual reloads), so a slow or stale response can never overwrite
 * a newer result. Concurrent reload calls collapse to the latest one. The hook never
 * polls: data changes only on mount, on filter change, on explicit reload, or when the
 * global refresh event fires.
 */
export function useApi<T>(
  path: string,
  params: Record<string, QueryValue> = {},
  options: { enabled?: boolean } = {},
): AsyncState<T> {
  const enabled = options.enabled ?? true;
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(enabled);
  const [lastUpdatedAt, setLastUpdatedAt] = useState<number | null>(null);
  const [nonce, setNonce] = useState(0);
  const key = `${path}${JSON.stringify(params)}`;
  const paramsRef = useRef(params);
  paramsRef.current = params;

  useEffect(() => {
    if (!enabled) {
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    apiGet<T>(path, paramsRef.current, controller.signal)
      .then((result) => {
        if (controller.signal.aborted) return;
        setData(result);
        setError(null);
        setLastUpdatedAt(Date.now());
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (isAbortError(err) || controller.signal.aborted) return;
        setError(err instanceof Error ? err.message : "Request failed");
        setLoading(false);
      });
    return () => controller.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, enabled, nonce]);

  const reload = useCallback(() => setNonce((value) => value + 1), []);

  useEffect(() => {
    const onRefresh = () => reload();
    window.addEventListener(REFRESH_EVENT, onRefresh);
    return () => window.removeEventListener(REFRESH_EVENT, onRefresh);
  }, [reload]);

  return { data, error, loading, lastUpdatedAt, reload };
}

export function useDebouncedValue<T>(value: T, delayMs: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(value), delayMs);
    return () => window.clearTimeout(timer);
  }, [value, delayMs]);
  return debounced;
}

export function useDocumentTitle(title: string): void {
  useEffect(() => {
    const previous = document.title;
    document.title = title ? `${title} · HomeNet Monitor` : "HomeNet Monitor";
    return () => {
      document.title = previous;
    };
  }, [title]);
}

/** Trigger a refresh of every mounted useApi query (command palette action / global key). */
export function requestGlobalRefresh(): void {
  window.dispatchEvent(new Event(REFRESH_EVENT));
}

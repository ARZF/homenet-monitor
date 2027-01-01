/** Small typed fetch wrapper for the FastAPI backend under /api/v1. */

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;
  readonly unavailable: boolean;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
    this.unavailable = status === 503;
  }
}

export const API_BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? "/api/v1";

export type QueryValue = string | number | boolean | null | undefined;

export function buildQuery(params: Record<string, QueryValue>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}

function describeDetail(body: unknown, status: number, statusText: string): string {
  if (body && typeof body === "object" && "detail" in body) {
    const detail = (body as { detail?: unknown }).detail;
    if (typeof detail === "string" && detail.trim()) return detail;
    if (Array.isArray(detail) && detail.length > 0) {
      // FastAPI 422 validation errors: [{loc, msg, type}, ...]
      return detail
        .map((item) => {
          if (item && typeof item === "object") {
            const entry = item as { loc?: unknown[]; msg?: string };
            const loc = Array.isArray(entry.loc) ? entry.loc.filter((p) => p !== "query").join(".") : "";
            return loc ? `${loc}: ${entry.msg ?? "invalid value"}` : (entry.msg ?? "invalid value");
          }
          return String(item);
        })
        .join("; ");
    }
  }
  if (status >= 500) {
    return `The backend is unavailable (HTTP ${status}). Check that the backend is running and its database is available.`;
  }
  return statusText ? `Request failed (${status} ${statusText})` : `Request failed (${status})`;
}

export async function apiGet<T>(
  path: string,
  params: Record<string, QueryValue> = {},
  signal?: AbortSignal,
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}${buildQuery(params)}`, {
      signal,
      headers: { Accept: "application/json" },
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new ApiError(0, "The API is unreachable. Check that the backend is running.");
  }
  const text = await response.text();
  let body: unknown = null;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      body = null;
    }
  }
  if (!response.ok) {
    throw new ApiError(response.status, describeDetail(body, response.status, response.statusText));
  }
  return body as T;
}

export function isAbortError(error: unknown): boolean {
  return error instanceof DOMException && error.name === "AbortError";
}

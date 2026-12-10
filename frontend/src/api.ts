import { t } from "./i18n";
import { useStore } from "./store";
import type { SubscriptionInfo } from "./types";

let onUnauthorized = (_message: string) => {};
export function setUnauthorizedHandler(handler: (message: string) => void) {
  onUnauthorized = handler;
}

export interface ApiError extends Error {
  unauthorized?: boolean;
  // Machine-readable error code from the standard {"error":{code,message}}
  // body (e.g. "cycle_detected"); callers that can localize a known code do.
  code?: string;
}

function unauthorizedError(): ApiError {
  const error = new Error(t("api.unauthorized")) as ApiError;
  error.unauthorized = true;
  return error;
}

export async function api<T = unknown>(
  path: string,
  options: RequestInit = {},
  onItem?: (item: T) => void,
): Promise<T | null> {
  const currentSession = useStore.getState().session;
  const headers: Record<string, string> = { Accept: "application/json" };
  const token = useStore.getState().token;
  if (token) headers.Authorization = "Bearer " + token;
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, { ...options, headers, cache: "no-store", credentials: "same-origin" });
  if (response.status === 401) {
    if (currentSession === useStore.getState().session) onUnauthorized(token ? t("api.tokenInvalid") : "");
    throw unauthorizedError();
  }
  if (response.status === 204) return null;
  if (response.ok && onItem) {
    const reader = response.body!.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    try {
      for (;;) {
        const { value, done } = await reader.read();
        buffer += decoder.decode(value, { stream: !done });
        const lines = buffer.split("\n");
        buffer = lines.pop()!;
        for (const line of lines) if (line.trim()) onItem(JSON.parse(line));
        if (done) break;
      }
      if (buffer.trim()) onItem(JSON.parse(buffer));
    } finally {
      reader.releaseLock();
    }
    return null;
  }
  let result: unknown;
  try {
    result = await response.json();
  } catch {
    /* Keep the undefined result so the status-specific error wins. */
  }
  if (!response.ok) {
    const body = (result ?? {}) as { error?: { message?: string; code?: string } };
    const error = new Error(body.error?.message || t("api.requestFailed", { status: response.status })) as ApiError;
    if (body.error?.code) error.code = body.error.code;
    throw error;
  }
  if (result === undefined) throw new Error(t("api.invalidJSON"));
  return result as T;
}

// Batch operation payloads (backend: POST /api/nodes/enabled,
// /api/nodes/detour, /api/subscriptions/refresh, /api/subscriptions/delete).

interface NodesEnabledRequest {
  ids: string[];
  enabled: boolean;
}

interface NodesEnabledResult {
  updated: number;
}

interface NodesDetourRequest {
  ids: string[];
  // Empty string clears the detour of every listed node.
  target: string;
}

interface NodesDetourResult {
  updated: number;
}

interface SubscriptionsRefreshRequest {
  ids: string[];
}

interface SubscriptionsRefreshResult {
  subscriptions: SubscriptionInfo[];
  errors: string[];
  // Per-subscription refresh hints ("name: message"), e.g. manual imports
  // explaining that their content never changes on refresh.
  warnings?: string[];
}

interface SubscriptionsDeleteRequest {
  ids: string[];
}

interface SubscriptionsDeleteResult {
  deleted: number;
}

export function requestNodesEnabled(ids: string[], enabled: boolean): Promise<NodesEnabledResult | null> {
  const body: NodesEnabledRequest = { ids, enabled };
  return api<NodesEnabledResult>("/api/nodes/enabled", { method: "POST", body: JSON.stringify(body) });
}

export function requestNodesDetour(ids: string[], target: string): Promise<NodesDetourResult | null> {
  const body: NodesDetourRequest = { ids, target };
  return api<NodesDetourResult>("/api/nodes/detour", { method: "POST", body: JSON.stringify(body) });
}

export function requestSubscriptionsRefresh(ids: string[]): Promise<SubscriptionsRefreshResult | null> {
  const body: SubscriptionsRefreshRequest = { ids };
  return api<SubscriptionsRefreshResult>("/api/subscriptions/refresh", { method: "POST", body: JSON.stringify(body) });
}

export function requestSubscriptionsDelete(ids: string[]): Promise<SubscriptionsDeleteResult | null> {
  const body: SubscriptionsDeleteRequest = { ids };
  return api<SubscriptionsDeleteResult>("/api/subscriptions/delete", { method: "POST", body: JSON.stringify(body) });
}

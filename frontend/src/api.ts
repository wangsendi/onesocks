import { useStore } from "./store";

let onUnauthorized = (_message: string) => {};
export function setUnauthorizedHandler(handler: (message: string) => void) {
  onUnauthorized = handler;
}

export interface ApiError extends Error {
  unauthorized?: boolean;
}

function unauthorizedError(): ApiError {
  const error = new Error("需要登录") as ApiError;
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
    if (currentSession === useStore.getState().session) onUnauthorized(token ? "API token 无效" : "");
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
    const message = (result as { error?: { message?: string } })?.error?.message || `请求失败（HTTP ${response.status}）`;
    throw new Error(message);
  }
  if (result === undefined) throw new Error("服务返回了无效的 JSON。");
  return result as T;
}

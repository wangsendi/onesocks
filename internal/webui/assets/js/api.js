// HTTP access. main.js registers the unauthorized handler so this module does
// not need to import the login flow (which would close a dependency cycle
// through main).
import { state } from "./state.js";

let onUnauthorized = () => {};
export function setUnauthorizedHandler(handler) { onUnauthorized = handler; }

export async function api(path, options = {}, onResult) {
  const currentSession = state.session;
  const headers = { Accept: "application/json", ...options.headers };
  if (state.token) headers.Authorization = "Bearer " + state.token;
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, { ...options, headers, cache: "no-store", credentials: "same-origin" });
  if (response.status === 401) {
    if (currentSession === state.session) onUnauthorized(state.token ? "API token 无效" : "");
    const error = new Error("需要登录");
    error.unauthorized = true;
    throw error;
  }
  if (response.status === 204) return null;
  if (response.ok && onResult) {
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    try {
      while (true) {
        const { value, done } = await reader.read();
        buffer += decoder.decode(value, { stream: !done });
        const lines = buffer.split("\n");
        buffer = lines.pop();
        for (const line of lines) if (line.trim()) onResult(JSON.parse(line));
        if (done) break;
      }
      if (buffer.trim()) onResult(JSON.parse(buffer));
    } finally { reader.releaseLock(); }
    return;
  }
  let result;
  try { result = await response.json(); } catch {}
  if (!response.ok) throw new Error(result?.error?.message || `请求失败（HTTP ${response.status}）`);
  if (result === undefined) throw new Error("服务返回了无效的 JSON。");
  return result;
}

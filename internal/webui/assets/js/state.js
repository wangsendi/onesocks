// Shared state and UI primitives. Every other module imports from here; it
// imports nothing, which keeps the dependency graph acyclic at its root.
// Cross-module functions elsewhere are always function declarations so the
// module graph may reference them before evaluation (event-time calls only).

export const $ = (id) => document.getElementById(id);

const tokenKey = "onesocks.apiToken";

export const state = {
  config: null,
  nodes: [],
  subscriptions: [],
  status: null,
  generation: 0,
  detailID: "",
  format: "link",
  loading: false,
  busy: false,
  page: "nodes",
  nodePage: 1,
  session: 0,
  token: "",
  batch: null,
  probes: new Map(),
  detailPage: "connection",
  detailTrigger: null,
  editing: null,
  deleting: null,
};

export const extraFilterIDs = ["protocol-filter", "country-filter", "latency-status-filter", "ip-status-filter", "latency-max-filter", "score-max-filter"];
export const filterIDs = ["node-search", "subscription-filter", ...extraFilterIDs, "node-sort"];

export function savedToken(value) {
  try {
    if (value === undefined) return sessionStorage.getItem(tokenKey) || "";
    if (value) sessionStorage.setItem(tokenKey, value);
    else sessionStorage.removeItem(tokenKey);
  } catch { /* The current session also works without browser storage. */ }
  return "";
}

let noticeTimer;
export function notify(message, error = false, persistent = false) {
  clearTimeout(noticeTimer);
  $("notice-message").textContent = message;
  $("notice").classList.toggle("error", error);
  $("notice").hidden = !message;
  if (message && !error && !persistent) noticeTimer = setTimeout(() => { $("notice").hidden = true; }, 2600);
}

export function formError(id, message) {
  $(id).textContent = message;
  $(id).hidden = !message;
}

export function updateBusy() {
  $("reload-button").disabled = state.loading || state.busy;
  $("reload-button").textContent = state.loading ? "加载中…" : "刷新列表";
  $("add-button").disabled = state.busy;
  $("warp-button").disabled = state.busy;
  for (const id of ["nodes-content", "subscriptions-content"]) $(id).setAttribute("aria-busy", String(state.loading));
  document.querySelectorAll("[data-mutation], #subscription-form button, #subscription-form input, #subscription-form textarea, #delete-form button, #warp-form button, #warp-form input").forEach((element) => { element.disabled = state.busy; });
}

export function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function action(label, callback, className = "", mutation = false) {
  const button = element("button", "text-button " + className, label);
  button.type = "button";
  if (mutation) { button.dataset.mutation = ""; button.disabled = state.busy; }
  button.addEventListener("click", callback);
  return button;
}

export function duration(seconds) {
  const minutes = Math.floor(Math.max(0, seconds) / 60);
  if (minutes < 1) return "不到 1 分钟";
  if (minutes < 60) return minutes + " 分钟";
  if (minutes < 1440) return Math.floor(minutes / 60) + " 小时 " + minutes % 60 + " 分钟";
  return Math.floor(minutes / 1440) + " 天 " + Math.floor(minutes % 1440 / 60) + " 小时";
}

export function dateTime(value) {
  if (!value) return "尚未更新";
  return new Date(value).toLocaleString("zh-CN", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

export function formatBytes(value) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
  const index = value > 0 ? Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1) : 0;
  return new Intl.NumberFormat("zh-CN", { maximumFractionDigits: 2 }).format(value / 1024 ** index) + " " + units[index];
}

export function countryName(info) {
  if (!info) return "—";
  try { return new Intl.DisplayNames(["zh-CN"], { type: "region" }).of(info.country_code) || info.country || "—"; }
  catch { return info.country || info.country_code || "—"; }
}

export function scoreText(data) { return typeof data?.score === "number" ? String(data.score) : "—"; }

export function shellQuote(value) { return "'" + value.replace(/'/g, "'\"'\"'") + "'"; }

export function defaultAddress(address) {
  try {
    const url = new URL("socks5://" + address);
    if (["0.0.0.0", "[::]"].includes(url.hostname)) url.hostname = location.hostname;
    return url.host;
  } catch { return address; }
}

export function sourceName(id) { return state.subscriptions.find((item) => item.id === id)?.name || id; }

export function nodeName(node) {
  const prefix = sourceName(node.subscription_id) + "-";
  return node.name.startsWith(prefix) ? node.name.slice(prefix.length) : node.name;
}

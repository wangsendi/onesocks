// Entry module: boot, login, polling, status rendering and event wiring.
// Helpers live in js/state.js (state + primitives), js/api.js (HTTP),
// js/nodes.js, js/probes.js, js/dialogs.js and js/subscriptions.js. Cross-
// module exports are function declarations, so the intentional import cycles
// between the table, probe and dialog modules resolve at call time.
import { $, state, savedToken, notify, formError, updateBusy, filterIDs, duration, defaultAddress } from "./js/state.js";
import { api, setUnauthorizedHandler } from "./js/api.js";
import { renderNodes, renderFilter, applyFilters, changePage, setExportOpen, exportNodes } from "./js/nodes.js";
import { probeNode, probeFiltered, stopProbes } from "./js/probes.js";
import { renderConnection, copyInput, openSubscription, openDelete } from "./js/dialogs.js";
import { renderSubscriptions, switchPage, mutate, refreshSubscription } from "./js/subscriptions.js";

let pollTimer;

export async function loadData() {
  const currentSession = state.session;
  state.loading = true;
  updateBusy();
  try {
    const [config, status, nodes, subscriptions] = await Promise.all([api("/api/config"), api("/api/status"), api("/api/nodes"), api("/api/subscriptions")]);
    if (currentSession !== state.session) return false;
    if (!state.config) {
      $("socks-address").value = defaultAddress(config.socks_listen);
      $("socks-password").value = config.socks_password || "anything";
    }
    state.config = config;
    state.status = status;
    const previous = new Map(state.nodes.map((node) => [node.id, node]));
    state.nodes = (nodes.items || []).map((node) => {
      const old = previous.get(node.id);
      for (const key of ["latency", "ip_check"]) {
        if (old?.[key] && (!node[key] || Date.parse(old[key].checked_at) > Date.parse(node[key].checked_at))) node[key] = old[key];
      }
      return node;
    });
    state.subscriptions = subscriptions.items || [];
    state.generation = nodes.generation;
    renderStatus();
    renderSubscriptions();
    renderFilter();
    renderNodes();
    $("nodes-count").textContent = state.nodes.length;
    $("subscriptions-count").textContent = state.subscriptions.length;
    $("last-sync").textContent = "更新于 " + new Date().toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" });
    return true;
  } finally {
    if (currentSession === state.session) { state.loading = false; updateBusy(); }
  }
}

function renderStatus(disconnected = false) {
  const status = state.status;
  $("status-dot").className = "status-dot" + (!disconnected && status?.ready ? " ready" : "") + (!disconnected && status?.updating ? " updating" : "");
  $("service-state").textContent = disconnected ? "连接中断" : status?.updating ? "订阅更新中" : status?.ready ? "服务运行中" : "正在准备";
  $("runtime-info").textContent = status ? "已运行 " + duration(status.uptime_seconds) : "";
  $("version-value").textContent = status?.version ? "v" + status.version.replace(/^v/, "") : "onesocks";
  $("update-hint").textContent = !disconnected && status?.generation !== state.generation ? "节点已更新" : "";
}

function pollStatus() {
  clearTimeout(pollTimer);
  if ($("app").hidden) return;
  pollTimer = setTimeout(async () => {
    if (!document.hidden && !state.loading && !state.busy) {
      const currentSession = state.session;
      try {
        const status = await api("/api/status");
        if (currentSession === state.session) { state.status = status; renderStatus(); }
      } catch (error) { if (!error.unauthorized && currentSession === state.session) renderStatus(true); }
    }
    pollStatus();
  }, 15000);
}

export function showLogin(message = "") {
  state.session++;
  stopProbes();
  state.probes.clear();
  state.batch = null;
  $("probe-progress").textContent = "";
  state.token = "";
  savedToken("");
  clearTimeout(pollTimer);
  document.querySelectorAll("dialog[open]").forEach((dialog) => dialog.close());
  state.nodes = [];
  state.subscriptions = [];
  state.config = null;
  state.detailID = "";
  state.loading = false;
  state.busy = false;
  for (const id of filterIDs) $(id).value = "";
  state.nodePage = 1;
  setExportOpen(false);
  renderFilter();
  $("boot-panel").hidden = true;
  $("app").hidden = true;
  $("login-panel").hidden = false;
  $("api-token").value = "";
  $("socks-password").value = "";
  formError("login-error", message);
  notify("");
  renderNodes();
  renderSubscriptions();
  $("api-token").focus();
}

function revealApp() {
  $("boot-panel").hidden = true;
  $("login-panel").hidden = true;
  $("app").hidden = false;
  $("logout-button").hidden = !state.config.api_token;
  pollStatus();
}

async function start() {
  $("boot-panel").hidden = false;
  $("boot-retry").hidden = true;
  $("boot-title").textContent = "正在连接服务";
  $("boot-message").textContent = "加载节点与订阅…";
  try {
    state.token = savedToken();
    if (await loadData()) revealApp();
  } catch (error) {
    if (error.unauthorized) return;
    $("boot-title").textContent = "暂时无法连接服务";
    $("boot-message").textContent = error.message;
    $("boot-retry").hidden = false;
  }
}

setUnauthorizedHandler((message) => showLogin(message));

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const attempt = ++state.session;
  state.token = $("api-token").value.trim();
  $("login-submit").disabled = true;
  $("login-submit").textContent = "正在验证…";
  formError("login-error", "");
  try {
    if (await loadData()) {
      savedToken(state.token);
      $("api-token").value = "";
      notify("");
      revealApp();
    }
  } catch (error) { if (!error.unauthorized && attempt === state.session) formError("login-error", error.message); }
  finally { $("login-submit").disabled = false; $("login-submit").textContent = "登录后台"; }
});

$("subscription-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const input = {};
  const name = $("subscription-name").value.trim();
  const url = $("subscription-url").value.trim();
  const interval = $("subscription-interval").value.trim();
  if (name) input.name = name;
  if (url) input.url = url;
  if (interval || $("subscription-advanced").open) input.refresh_interval = interval;
  formError("subscription-error", "");
  mutate(state.editing ? "/api/subscriptions/" + encodeURIComponent(state.editing.id) : "/api/subscriptions", { method: state.editing ? "PATCH" : "POST", body: JSON.stringify(input) }, state.editing ? "订阅已保存。" : (result) => `已添加订阅，导入 ${result.subscription.node_count} 个节点。`, $("subscription-submit"), "subscription-dialog", "subscription-error");
});

$("delete-form").addEventListener("submit", (event) => {
  event.preventDefault();
  formError("delete-error", "");
  mutate("/api/subscriptions/" + encodeURIComponent(state.deleting.id), { method: "DELETE" }, "订阅已删除。", $("delete-submit"), "delete-dialog", "delete-error");
});

$("reload-button").addEventListener("click", async () => {
  try { await loadData(); notify("列表已更新。"); } catch (error) { if (!error.unauthorized) { renderStatus(true); notify("加载失败：" + error.message, true); } }
});
$("nodes-tab").addEventListener("click", () => switchPage("nodes"));
$("subscriptions-tab").addEventListener("click", () => switchPage("subscriptions"));
for (const id of filterIDs) $(id).addEventListener($(id).tagName === "SELECT" ? "change" : "input", applyFilters);
$("filters-toggle").addEventListener("click", () => {
  $("node-filters").hidden = !$("node-filters").hidden;
  $("filters-toggle").setAttribute("aria-expanded", String(!$("node-filters").hidden));
});
$("filters-reset").addEventListener("click", () => {
  for (const id of filterIDs) $(id).value = "";
  renderFilter();
  applyFilters();
});
$("page-size").addEventListener("change", applyFilters);
$("page-prev").addEventListener("click", () => changePage(state.nodePage - 1));
$("page-next").addEventListener("click", () => changePage(state.nodePage + 1));
$("page-list").addEventListener("click", (event) => {
  const button = event.target.closest("[data-page]");
  if (button) changePage(button.dataset.page);
});
$("page-jump").addEventListener("submit", (event) => {
  event.preventDefault();
  changePage($("page-number").value);
  $("page-number").value = "";
});
$("export-toggle").addEventListener("click", () => setExportOpen($("export-options").hidden));
document.querySelectorAll("[data-export]").forEach((button) => button.addEventListener("click", () => exportNodes(button.dataset.export)));
document.addEventListener("click", (event) => { if (!event.target.closest(".export-control")) setExportOpen(false); });
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !$("export-options").hidden) {
    setExportOpen(false);
    $("export-toggle").focus();
  }
});
for (const id of ["add-button", "empty-add-button", "subscriptions-empty-add"]) $(id).addEventListener("click", () => openSubscription());
$("warp-button").addEventListener("click", () => {
  if (state.busy) return;
  formError("warp-error", "");
  $("warp-dialog").showModal();
  $("warp-count").focus();
});
$("warp-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const count = Math.trunc(Number($("warp-count").value)) || 0;
  formError("warp-error", "");
  mutate("/api/warp/register", { method: "POST", body: JSON.stringify({ count }) },
    (result) => `已注册并导入，WARP 订阅现共 ${result.subscription.node_count} 个节点。`, $("warp-submit"), "warp-dialog", "warp-error");
});
for (const id of ["socks-address", "socks-password"]) $(id).addEventListener("input", renderConnection);
for (const format of ["link", "curl"]) $(format + "-tab").addEventListener("click", () => { state.format = format; renderConnection(); });
$("connection-copy").addEventListener("click", () => copyInput($("connection-preview"), state.format === "link" ? "SOCKS5 链接" : "curl 命令"));
$("username-copy").addEventListener("click", () => copyInput($("selected-username"), "用户名"));
$("connection-close").addEventListener("click", () => $("connection-dialog").close());
$("connection-dialog").addEventListener("close", () => {
  if (!$("app").hidden) (state.detailTrigger?.isConnected ? state.detailTrigger : $("node-search")).focus({ preventScroll: true });
  state.detailTrigger = null;
  state.detailID = "";
});
for (const page of ["connection", "diagnostics"]) $(page + "-tab").addEventListener("click", () => { state.detailPage = page; renderConnection(); });
$("latency-test").addEventListener("click", () => probeNode(state.detailID, "latency"));
$("ip-test").addEventListener("click", () => probeNode(state.detailID, "ip-check"));
$("latency-all").addEventListener("click", () => probeFiltered("latency"));
$("ip-all").addEventListener("click", () => probeFiltered("ip-check"));
$("ip-missing").addEventListener("click", () => probeFiltered("ip-check", true));
$("probe-stop").addEventListener("click", stopProbes);
$("logout-button").addEventListener("click", () => showLogin());
$("boot-retry").addEventListener("click", start);
$("notice-dismiss").addEventListener("click", () => notify(""));
document.querySelectorAll(".close-dialog").forEach((button) => button.addEventListener("click", () => button.closest("dialog").close()));
for (const id of ["subscription-dialog", "delete-dialog", "warp-dialog"]) $(id).addEventListener("cancel", (event) => { if (state.busy) event.preventDefault(); });
start();

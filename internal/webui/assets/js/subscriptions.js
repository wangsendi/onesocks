// Subscription table and the shared mutation helper for write operations.
import { $, state, element, action, notify, formError, updateBusy, dateTime, formatBytes, sourceName } from "./state.js";
import { api } from "./api.js";
import { renderNodes } from "./nodes.js";
import { openSubscription, openDelete } from "./dialogs.js";
import { loadData } from "../app.js";

function subscriptionTrafficCell(subscription) {
  const cell = element("td", "subscription-traffic");
  const traffic = subscription.traffic;
  if (!traffic) {
    cell.append(element("span", "muted", "流量未提供"));
    return cell;
  }
  const used = traffic.upload_bytes != null && traffic.download_bytes != null ? traffic.upload_bytes + traffic.download_bytes : null;
  const total = traffic.total_bytes > 0 ? traffic.total_bytes : null;
  const remaining = used != null && total != null ? Math.max(0, total - used) : null;
  cell.append(element("div", "cell-title", remaining != null ? "剩余 " + formatBytes(remaining) : used != null ? "已用 " + formatBytes(used) : "用量未提供"));
  const detail = [used != null && remaining != null ? "已用 " + formatBytes(used) : "", total != null ? "总计 " + formatBytes(total) : "总额未提供"].filter(Boolean).join(" / ");
  cell.append(element("span", "cell-detail", detail));
  const expiry = traffic.expires_at ? new Date(traffic.expires_at) : null;
  const expires = element("span", "cell-detail", expiry ? (expiry <= new Date() ? "已到期 · " : "到期 ") + expiry.toLocaleString("zh-CN", { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }) : "到期时间未提供");
  expires.classList.toggle("metric-error", !!expiry && expiry <= new Date());
  cell.append(expires);
  cell.title = [
    "服务商统计，更新于 " + dateTime(subscription.last_success_at),
    traffic.upload_bytes != null ? "上传 " + formatBytes(traffic.upload_bytes) : "上传量未提供",
    traffic.download_bytes != null ? "下载 " + formatBytes(traffic.download_bytes) : "下载量未提供",
  ].join("\n");
  return cell;
}

export function renderSubscriptions() {
  const rows = document.createDocumentFragment();
  for (const subscription of state.subscriptions) {
    const row = document.createElement("tr");
    const name = element("td");
    const url = element("code", "cell-detail subscription-url", subscription.url);
    url.title = subscription.url;
    name.append(element("div", "cell-title", subscription.name), url, element("span", "cell-detail", "每 " + subscription.refresh_interval + " 自动更新"));
    const count = element("td");
    count.textContent = subscription.node_count;
    const sync = element("td");
    sync.append(element("span", "sync-state" + (subscription.last_error ? " failed" : ""), subscription.last_error ? "更新失败" : subscription.last_success_at ? "已同步" : "尚未同步"), element("span", "cell-detail", "最近成功 " + dateTime(subscription.last_success_at)));
    if (subscription.last_error) sync.append(element("span", "cell-detail error-detail", subscription.last_error));
    const controls = element("td");
    const buttons = element("div", "row-actions");
    buttons.append(action("刷新", (event) => refreshSubscription(subscription, event.currentTarget), "", true), action("编辑", () => openSubscription(subscription), "", true), action("删除", () => openDelete(subscription), "delete-action", true));
    controls.append(buttons);
    row.append(name, count, subscriptionTrafficCell(subscription), sync, controls);
    rows.append(row);
  }
  $("subscriptions-body").replaceChildren(rows);
  $("subscriptions-body").closest("table").hidden = state.subscriptions.length === 0;
  $("subscriptions-empty").hidden = state.subscriptions.length !== 0;
  $("subscription-results").textContent = `共 ${state.subscriptions.length} 个订阅`;
}

export function switchPage(page) {
  state.page = page;
  for (const id of ["nodes", "subscriptions"]) {
    $(id + "-panel").hidden = id !== page;
    $(id + "-tab").classList.toggle("active", id === page);
    if (id === page) $(id + "-tab").setAttribute("aria-current", "page");
    else $(id + "-tab").removeAttribute("aria-current");
  }
  $("page-title").textContent = page === "nodes" ? "节点池" : "订阅管理";
}

export async function mutate(path, options, success, button, dialogID = "", errorID = "") {
  if (state.busy) return;
  const currentSession = state.session;
  const buttonText = button.textContent;
  state.busy = true;
  updateBusy();
  const pendingText = { DELETE: "删除中…", PATCH: "保存中…", POST: "拉取中…" };
  button.textContent = dialogID ? pendingText[options.method] : "刷新中…";
  button.setAttribute("aria-busy", "true");
  notify("");
  try {
    const result = await api(path, options);
    if (currentSession !== state.session) return;
    if (dialogID) $(dialogID).close();
    const warnings = result?.warnings || [];
    const message = typeof success === "function" ? success(result) : success;
    notify(message + (warnings.length ? "\n" + warnings.join("\n") : ""), false, warnings.length > 0);
    try {
      await loadData();
      if (options.method === "POST" && path === "/api/subscriptions" && state.page === "nodes") {
        $("subscription-filter").value = result.subscription.id;
        renderNodes();
      }
    } catch (error) { if (!error.unauthorized) notify(message + " 列表加载失败：" + error.message, true); }
  } catch (error) {
    if (!error.unauthorized && currentSession === state.session) {
      if (errorID) formError(errorID, error.message);
      else {
        notify(error.message, true);
        try { await loadData(); } catch { /* Keep the original operation error visible. */ }
      }
    }
  } finally {
    button.textContent = buttonText;
    button.removeAttribute("aria-busy");
    if (currentSession === state.session) { state.busy = false; updateBusy(); }
  }
}

export function refreshSubscription(subscription, button) {
  return mutate("/api/subscriptions/" + encodeURIComponent(subscription.id) + "/refresh", { method: "POST" }, (result) => `订阅已刷新，共 ${result.subscription.node_count} 个节点。`, button);
}

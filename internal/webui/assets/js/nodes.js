// Node table: filtering, incremental rendering, pagination and exports.
import { $, state, element, action, extraFilterIDs, filterIDs, notify, countryName, scoreText, sourceName, nodeName } from "./state.js";
import { renderConnection, renderDiagnostics, openNode, exportConnectionValues } from "./dialogs.js";
import { probeStatus, renderProbeControls, probeState } from "./probes.js";

function ipReport(node) { return node.ip_check?.error ? null : node.ip_check?.data; }
function nodeLatency(node) { return !node.latency?.error && typeof node.latency?.milliseconds === "number" ? node.latency.milliseconds : null; }
function nodeScore(node) { const score = ipReport(node)?.score; return typeof score === "number" ? score : null; }

function filterOptions(id, label, entries) {
  const filter = $(id);
  const selected = filter.value;
  if (selected && !entries.some(([value]) => value === selected)) entries.push([selected, filter.selectedOptions[0].textContent]);
  const options = [["", label], ...entries];
  if (options.length === filter.options.length && options.every(([value, text], index) => filter.options[index].value === value && filter.options[index].textContent === text)) return;
  filter.replaceChildren(...options.map(([value, text]) => new Option(text, value)));
  filter.value = selected;
}

export function renderFilter() {
  filterOptions("subscription-filter", "全部订阅", state.subscriptions.map((sub) => [sub.id, sub.name]));
  const protocols = [...new Set(state.nodes.map((node) => node.protocol))].sort();
  filterOptions("protocol-filter", "全部协议", protocols.map((protocol) => [protocol, protocol]));
  const countries = new Map();
  for (const node of state.nodes) {
    const info = ipReport(node)?.ip_info;
    const key = String(info?.country_code || info?.country || "").toUpperCase();
    if (key) countries.set(key, countryName(info));
  }
  filterOptions("country-filter", "全部地区", [...countries].sort((a, b) => a[1].localeCompare(b[1], "zh-CN")));
}

export function filteredNodes() {
  const query = $("node-search").value.trim().toLocaleLowerCase();
  const subscriptionID = $("subscription-filter").value;
  const protocol = $("protocol-filter").value;
  const country = $("country-filter").value;
  const latencyState = $("latency-status-filter").value;
  const ipState = $("ip-status-filter").value;
  const maxLatency = $("latency-max-filter").value;
  const maxScore = $("score-max-filter").value;
  const nodes = state.nodes.filter((node) => {
    if (subscriptionID && node.subscription_id !== subscriptionID) return false;
    if (protocol && node.protocol !== protocol) return false;
    const info = ipReport(node)?.ip_info;
    if (country && String(info?.country_code || info?.country || "").toUpperCase() !== country) return false;
    if (latencyState && probeState(node.latency) !== latencyState) return false;
    if (ipState && probeState(node.ip_check) !== ipState) return false;
    if (maxLatency !== "" && (nodeLatency(node) === null || nodeLatency(node) > Number(maxLatency))) return false;
    if (maxScore !== "" && (nodeScore(node) === null || nodeScore(node) > Number(maxScore))) return false;
    const searchable = [node.name, node.username, node.protocol, sourceName(node.subscription_id), info?.ip, info?.country, info?.country_code, info?.city, countryName(info)].join(" ");
    return !query || searchable.toLocaleLowerCase().includes(query);
  });
  const sort = $("node-sort").value;
  const byName = (a, b) => a.name.localeCompare(b.name, "zh-CN", { numeric: true }) || a.id.localeCompare(b.id);
  if (sort === "name") nodes.sort(byName);
  if (sort.startsWith("latency-") || sort.startsWith("score-")) {
    const metric = sort.startsWith("latency-") ? nodeLatency : nodeScore;
    const direction = sort.endsWith("desc") ? -1 : 1;
    nodes.sort((a, b) => {
      const left = metric(a), right = metric(b);
      if (left === null || right === null) return left === right ? byName(a, b) : left === null ? 1 : -1;
      return (left - right) * direction || byName(a, b);
    });
  }
  return nodes;
}

export function applyFilters() { state.nodePage = 1; renderNodes(); }

function renderNodeMetrics(row, node) {
  const report = ipReport(node);
  const info = report?.ip_info;
  const latency = nodeLatency(node);
  row.querySelector(".ip-address").textContent = info?.ip || "—";
  row.querySelector(".ip-location").textContent = info ? [countryName(info), info.city].filter(Boolean).join(" · ") : "";
  for (const [kind, selector, result, value] of [
    ["latency", ".latency-cell", node.latency, latency === null ? "—" : latency + " ms"],
    ["ip-check", ".score-cell", node.ip_check, scoreText(report)],
  ]) {
    const cell = row.querySelector(selector);
    const pending = probeStatus(node.id, kind);
    cell.textContent = pending || (result?.error ? "失败" : !result ? "未检测" : value);
    cell.classList.toggle("metric-error", !pending && !!result?.error);
    cell.classList.toggle("metric-muted", !!pending || (!result?.error && value === "—"));
    cell.dataset.verdict = kind === "ip-check" && !pending ? report?.verdict || "" : "";
    cell.title = pending ? "" : result?.error || "";
  }
}

// Probe feeds report one result at a time; coalescing their refreshes into a
// single trailing render keeps a several-hundred-node batch from re-rendering
// the table and rebuilding the filter options per result. Dirty IDs make sure
// an open diagnostics dialog still sees its own update after coalescing.
const probeDirty = new Set();
let probeRenderTimer;

export function updateProbeNode(id) {
  probeDirty.add(id);
  clearTimeout(probeRenderTimer);
  probeRenderTimer = setTimeout(() => {
    probeRenderTimer = 0;
    renderFilter();
    renderNodes(false);
    if (probeDirty.has(state.detailID)) {
      const node = state.nodes.find((item) => item.id === state.detailID);
      if (node) renderDiagnostics(node);
    }
    probeDirty.clear();
  }, 200);
}

export function renderNodes(updateDetails = true) {
  const nodes = filteredNodes();
  if (!state.nodes.some((node) => node.id === state.detailID)) state.detailID = "";
  const pageSize = Number($("page-size").value);
  const pages = Math.max(1, Math.ceil(nodes.length / pageSize));
  state.nodePage = Math.max(1, Math.min(state.nodePage, pages));
  const offset = (state.nodePage - 1) * pageSize;
  const visible = nodes.slice(offset, offset + pageSize);
  const body = $("nodes-body");
  const focused = document.activeElement;
  const existing = new Map(Array.from(body.rows, (row) => [row.dataset.nodeId, row]));
  const visibleIDs = new Set(visible.map((node) => node.id));
  let focusRemoved = false;
  for (const [id, row] of existing) {
    if (visibleIDs.has(id)) continue;
    focusRemoved ||= row.contains(document.activeElement);
    row.remove();
  }
  visible.forEach((node, index) => {
    const row = existing.get(node.id) || createNodeRow(node.id);
    row.querySelector(".cell-title").textContent = nodeName(node);
    row.querySelector(".protocol-name").textContent = node.protocol.toUpperCase();
    row.querySelector(".source-label").textContent = sourceName(node.subscription_id);
    const choose = row.querySelector(".connect-action");
    choose.setAttribute("aria-label", "连接 " + node.name);
    row.querySelector(".inspect-action").setAttribute("aria-label", "检测详情 " + node.name);
    renderNodeMetrics(row, node);
    if (body.rows[index] !== row) body.insertBefore(row, body.rows[index] || null);
  });
  if (focusRemoved) $("node-search").focus({ preventScroll: true });
  else if (body.contains(focused) && document.activeElement !== focused) focused.focus({ preventScroll: true });
  body.closest("table").hidden = nodes.length === 0;
  $("nodes-empty").hidden = nodes.length !== 0;
  $("nodes-empty-title").textContent = state.nodes.length ? "没有匹配的节点" : "还没有节点";
  $("empty-add-button").hidden = state.nodes.length > 0;
  $("node-results").textContent = nodes.length === state.nodes.length ? `共 ${nodes.length} 个节点` : `${nodes.length} / ${state.nodes.length} 个节点`;
  renderPagination(nodes.length, pageSize, pages, offset);
  const activeFilters = extraFilterIDs.filter((id) => $(id).value !== "").length;
  $("filters-toggle").textContent = activeFilters ? `筛选 · ${activeFilters}` : "筛选";
  $("filters-reset").disabled = !filterIDs.some((id) => $(id).value !== "");
  $("export-toggle").disabled = nodes.length === 0;
  $("export-toggle").textContent = `导出（${nodes.length}）`;
  if (!nodes.length) setExportOpen(false);
  if (updateDetails) renderConnection();
  renderProbeControls(nodes);
}

function createNodeRow(id) {
  const row = element("tr");
  row.dataset.nodeId = id;
  const name = element("td");
  const meta = element("div", "node-meta");
  meta.append(element("span", "protocol-name"), element("span", "source-label"));
  name.append(element("div", "cell-title"), meta);
  const exit = element("td", "exit-cell");
  exit.dataset.label = "出口 IP / 地区";
  exit.append(element("span", "ip-address"), element("span", "ip-location"));
  const latency = element("td", "node-metric latency-cell");
  latency.dataset.label = "延迟";
  const score = element("td", "node-metric score-cell");
  score.dataset.label = "风险评分";
  const controls = element("td");
  const buttons = element("div", "row-actions");
  buttons.append(action("连接", (event) => openNode(id, "connection", event.currentTarget), "connect-action"), action("详情", (event) => openNode(id, "diagnostics", event.currentTarget), "inspect-action"));
  for (const button of buttons.children) {
    button.setAttribute("aria-haspopup", "dialog");
    button.setAttribute("aria-controls", "connection-dialog");
  }
  controls.append(buttons);
  row.append(name, exit, latency, score, controls);
  return row;
}

function renderPagination(total, pageSize, pages, offset) {
  $("node-pagination").hidden = total === 0;
  $("page-range").textContent = total ? `显示 ${offset + 1}–${Math.min(offset + pageSize, total)}，共 ${total} 个` : "";
  $("page-number").max = pages;
  $("page-total").textContent = pages;
  $("page-jump").hidden = pages <= 5;
  $("page-prev").disabled = state.nodePage === 1;
  $("page-next").disabled = state.nodePage === pages;
  const list = $("page-list");
  const key = `${state.nodePage}/${pages}`;
  if (list.dataset.pages === key) return;
  const focused = list.contains(document.activeElement);
  const current = state.nodePage;
  const numbers = pages <= 5 ? Array.from({ length: pages }, (_, i) => i + 1)
    : current <= 3 ? [1, 2, 3, null, pages]
    : current >= pages - 2 ? [1, null, pages - 2, pages - 1, pages]
    : [1, null, current, null, pages];
  list.replaceChildren(...numbers.map((page) => {
    if (page === null) {
      const gap = element("span", "page-gap", "…");
      gap.setAttribute("aria-hidden", "true");
      return gap;
    }
    const button = element("button", "page-button", page);
    button.type = "button";
    button.dataset.page = page;
    button.setAttribute("aria-label", `第 ${page} 页`);
    if (page === current) button.setAttribute("aria-current", "page");
    return button;
  }));
  list.dataset.pages = key;
  if (focused) list.querySelector('[aria-current="page"]').focus({ preventScroll: true });
}

export function changePage(page) {
  state.nodePage = Math.trunc(Number(page)) || 1;
  renderNodes();
  $("page-list").querySelector('[aria-current="page"]').focus({ preventScroll: true });
  $("nodes-panel").scrollIntoView({ block: "start" });
}

export function setExportOpen(open) {
  $("export-options").hidden = !open;
  $("export-toggle").setAttribute("aria-expanded", String(open));
}

export function exportNodes(format) {
  const nodes = filteredNodes();
  if (!nodes.length) return;
  try {
    const rows = nodes.map((node) => {
      const subscription = state.subscriptions.find((item) => item.id === node.subscription_id);
      return { ...node, subscription_name: sourceName(node.subscription_id), subscription_url: subscription?.url || "", socks5: exportConnectionValues(node).link };
    });
    let content, mime;
    if (format === "txt") {
      content = rows.map((row) => row.socks5).join("\n") + "\n";
      mime = "text/plain";
    } else if (format === "json") {
      content = JSON.stringify(rows, null, 2) + "\n";
      mime = "application/json";
    } else {
      const fields = [
        ["节点名称", (node) => node.name], ["用户名", (node) => node.username],
        ["订阅", (node) => node.subscription_name], ["订阅链接", (node) => node.subscription_url],
        ["协议", (node) => node.protocol], ["SOCKS5 链接", (node) => node.socks5],
        ["出口 IP", (node) => ipReport(node)?.ip_info?.ip],
        ["国家/地区", (node) => countryName(ipReport(node)?.ip_info)],
        ["城市", (node) => ipReport(node)?.ip_info?.city],
        ["延迟(ms)", nodeLatency], ["评分", nodeScore],
        ["风险结论", (node) => ipReport(node)?.verdict], ["信誉", (node) => ipReport(node)?.reputation],
        ["延迟检测时间", (node) => node.latency?.checked_at], ["延迟错误", (node) => node.latency?.error],
        ["IP 检测时间", (node) => node.ip_check?.checked_at], ["IP 检测错误", (node) => node.ip_check?.error],
      ];
      const csv = (value) => '"' + String(value ?? "").replace(/"/g, '""') + '"';
      content = "﻿" + [fields.map(([label]) => csv(label)).join(","), ...rows.map((node) => fields.map(([, value]) => csv(value(node))).join(","))].join("\r\n") + "\r\n";
      mime = "text/csv";
    }
    const url = URL.createObjectURL(new Blob([content], { type: mime + ";charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `onesocks-${new Date().toISOString().slice(0, 10)}.${format}`;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
    notify(`已导出 ${rows.length} 个节点`);
  } catch (error) { notify("导出失败：" + error.message, true); }
  setExportOpen(false);
  $("export-toggle").focus();
}

// Dialogs: node details (connection + diagnostics), and subscription forms.
import { $, state, element, notify, formError, dateTime, countryName, scoreText, shellQuote, sourceName, nodeName } from "./state.js";
import { filteredNodes } from "./nodes.js";
import { probeStatus, renderProbeControls } from "./probes.js";

export function openNode(id, page, trigger) {
  state.detailID = id;
  state.detailPage = page;
  state.detailTrigger = trigger;
  renderConnection();
  renderProbeControls(filteredNodes());
  if (!$("connection-dialog").open) $("connection-dialog").showModal();
  const invalid = $("connection-panel").querySelector('[aria-invalid="true"]');
  (page === "diagnostics" ? $("diagnostics-tab") : invalid || $("connection-copy")).focus({ preventScroll: true });
}

function renderDetailPage() {
  for (const page of ["connection", "diagnostics"]) {
    $(page + "-tab").setAttribute("aria-pressed", String(page === state.detailPage));
  }
  $("connection-settings").hidden = state.detailPage !== "connection";
  $("diagnostics-panel").hidden = state.detailPage !== "diagnostics";
}

function connectionValues(node) {
  let address;
  try { address = new URL("socks5://" + $("socks-address").value.trim()); } catch {}
  if (!address?.hostname || !address.port || address.username || address.password || address.search || address.hash || (address.pathname && address.pathname !== "/")) {
    $("socks-address").setAttribute("aria-invalid", "true");
    throw new Error("代理地址无效");
  }
  const password = $("socks-password").value || state.config.socks_password || "anything";
  const link = `socks5://${encodeURIComponent(node.username)}:${encodeURIComponent(password)}@${address.host}`;
  const command = "curl --proxy " + shellQuote("socks5h://" + address.host) + " \\\n  --proxy-user " + shellQuote(node.username + ":" + password) + " \\\n  https://ipinfo.io/json";
  return { link, curl: command };
}

// Export reuses the dialog's SOCKS5 link format so there is one definition.
export function exportConnectionValues(node) { return connectionValues(node); }

export function renderConnection() {
  const node = state.nodes.find((item) => item.id === state.detailID);
  $("connection-details").hidden = !node;
  $("connection-preview").value = "";
  $("selected-username").value = node?.username || "";
  $("connection-copy").disabled = true;
  $("copy-hint").hidden = true;
  for (const id of ["socks-address", "socks-password"]) $(id).removeAttribute("aria-invalid");
  formError("connection-error", "");
  if (!node) {
    if ($("connection-dialog").open) $("connection-dialog").close();
    return;
  }
  $("selected-name").textContent = nodeName(node);
  $("selected-protocol").textContent = node.protocol.toUpperCase();
  $("selected-source").textContent = sourceName(node.subscription_id);
  renderDetailPage();
  renderDiagnostics(node);
  $("link-tab").setAttribute("aria-pressed", String(state.format === "link"));
  $("curl-tab").setAttribute("aria-pressed", String(state.format === "curl"));
  $("connection-preview-label").textContent = state.format === "link" ? "连接链接" : "测试命令";
  $("connection-preview").classList.toggle("command", state.format === "curl");
  $("connection-copy").textContent = state.format === "link" ? "复制 SOCKS5 链接" : "复制 curl 命令";
  try {
    $("connection-preview").value = connectionValues(node)[state.format];
    $("connection-copy").disabled = false;
  } catch (error) { formError("connection-error", error.message); }
}

export async function copyInput(input, label) {
  if (!input.value) return;
  formError("copy-hint", "");
  let copied = false;
  try {
    await navigator.clipboard.writeText(input.value);
    copied = true;
  } catch {
    const focused = document.activeElement;
    const { selectionStart, selectionEnd } = input;
    try {
      input.focus({ preventScroll: true });
      input.select();
      copied = document.execCommand("copy");
    } catch {}
    finally {
      input.setSelectionRange(selectionStart, selectionEnd);
      focused?.focus({ preventScroll: true });
    }
  }
  $("copy-hint").classList.toggle("form-error", !copied);
  formError("copy-hint", copied ? label + "已复制。" : "复制失败");
}

function detailField(list, label, value) {
  const row = element("div");
  const term = element("dt", "", label);
  row.append(term, element("dd", "", value === undefined || value === null || value === "" ? "—" : String(value)));
  list.append(row);
}

export function renderDiagnostics(node) {
  const latency = node.latency;
  $("latency-checked").textContent = latency ? dateTime(latency.checked_at) : "";
  $("latency-result").textContent = probeStatus(node.id, "latency") || latency?.error || (latency?.milliseconds != null ? latency.milliseconds + " ms" : "未检测");
  $("latency-result").classList.toggle("metric-error", !!latency?.error);
  const check = node.ip_check;
  const data = check?.error ? null : check?.data;
  $("ip-checked").textContent = check ? dateTime(check.checked_at) : "";
  $("ip-report").hidden = !data;
  const status = probeStatus(node.id, "ip-check");
  $("ip-empty").hidden = !!data && !status;
  $("ip-empty").textContent = status || check?.error || "未检测";
  $("ip-empty").classList.toggle("metric-error", !!check?.error);
  if (!data) return;
  const info = data.ip_info || {};
  $("ip-address").textContent = info.ip || "—";
  $("ip-location").textContent = [countryName(info), info.city].filter(Boolean).join(" · ");
  const verdicts = { clean: "未发现明显代理特征", suspicious: "存在可疑特征", vpn_likely: "较明显的代理特征", vpn_detected: "检测到代理 / VPN 特征" };
  const reputations = { allowlist: "白名单", greylist: "灰名单", blocklist: "黑名单" };
  const summary = $("risk-summary");
  summary.dataset.verdict = data.verdict || "";
  summary.replaceChildren(element("strong", "risk-score", scoreText(data)), element("div", "", "风险评分"));
  const fields = $("ip-fields");
  fields.replaceChildren();
  for (const field of [
    ["检测结论", verdicts[data.verdict] ? verdicts[data.verdict] + "（" + data.verdict + "）" : data.verdict],
    ["信誉状态", reputations[data.reputation] ? reputations[data.reputation] + "（" + data.reputation + "）" : data.reputation],
    ["置信值", data.confidence],
    ["国家 / 地区", [info.country, info.country_code].filter(Boolean).join(" / ")],
    ["城市", info.city],
    ["经纬度", info.lat != null && info.lon != null ? info.lat + ", " + info.lon : null],
    ["自治系统", info.asn],
    ["所属组织", info.org],
    ["网络运营商", info.isp],
    ["网络类型", info.type],
    ["VPN 信息源", info.vpn_provider_sources?.join("、")],
    ["基础 VPN 标记", info.is_vpn == null ? null : info.is_vpn ? "是" : "否"],
    ["基础代理标记", info.is_proxy == null ? null : info.is_proxy ? "是" : "否"],
    ["滥用联系邮箱", info.abuse_contact],
    ["所属网段", info.prefix],
    ["网段持有者", info.prefix_holder],
    ["检测模式", data.mode || "full"],
    ["请求编号", data.request_id],
  ]) detailField(fields, ...field);
  const flags = $("ip-flags");
  flags.replaceChildren();
  for (const [key, label] of [
    ["is_vpn", "VPN"], ["is_proxy", "代理"],
    ["is_tor", "Tor"], ["is_relay", "中继"],
    ["is_hosting", "托管 / 机房"], ["is_crawler", "爬虫"],
    ["is_satellite", "卫星网络"],
  ]) detailField(flags, label, data[key] == null ? null : data[key] ? "是" : "否");
  const signals = $("ip-signals");
  signals.replaceChildren();
  for (const signal of data.signals || []) {
    const entry = element("div", "signal-entry");
    entry.append(element("strong", "", signal.type), element("span", "cell-detail", (signal.matched ? "已命中" : "未命中") + " · 权重 " + (signal.weight ?? "未提供")), element("p", "", signal.detail || "—"));
    signals.append(entry);
  }
  if (!signals.childElementCount) signals.append(element("p", "field-help", "—"));
  $("ip-raw").textContent = JSON.stringify(data, null, 2);
}

export function openSubscription(subscription = null) {
  if (state.busy) return;
  state.editing = subscription;
  $("subscription-dialog-title").textContent = subscription ? "编辑订阅" : "添加订阅";
  $("subscription-submit").textContent = subscription ? "保存修改" : "添加并拉取";
  $("subscription-name").value = subscription?.name || "";
  $("subscription-name").placeholder = subscription ? "订阅名称" : "自动命名";
  $("subscription-url").value = subscription?.url || "";
  $("subscription-url").required = !subscription;
  $("subscription-url").placeholder = "https://…";
  $("subscription-interval").value = subscription?.refresh_interval || "";
  $("subscription-advanced").open = false;
  formError("subscription-error", "");
  $("subscription-dialog").showModal();
  $(subscription ? "subscription-name" : "subscription-url").focus();
}

export function openDelete(subscription) {
  if (state.busy) return;
  state.deleting = subscription;
  $("delete-description").textContent = "确定删除「" + subscription.name + "」？";
  formError("delete-error", "");
  $("delete-dialog").showModal();
}

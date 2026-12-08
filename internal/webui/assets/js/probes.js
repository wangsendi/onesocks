// Probe pipeline: single-node and streaming batch diagnostics.
import { $, state, notify } from "./state.js";
import { api } from "./api.js";
import { renderNodes, filteredNodes, updateProbeNode } from "./nodes.js";

export function probeState(result) { return !result ? "untested" : result.error ? "failed" : "success"; }

export function probeStatus(id, kind) {
  return state.probes.has(id + ":" + kind) ? "检测中…" : "";
}

export function renderProbeControls(nodes) {
  for (const [kind, prefix, label] of [["latency", "latency", "延迟探测"], ["ip-check", "ip", "IP 检测"]]) {
    const status = probeStatus(state.detailID, kind);
    $(prefix + "-test").disabled = !!status;
    $(prefix + "-test").textContent = status || label;
    $(prefix + "-all").disabled = !!state.batch || state.probes.size > 0 || !nodes.length;
    $(prefix + "-all").textContent = state.batch?.kind === kind && !state.batch.incompleteOnly ? "检测中…" : kind === "latency" ? "批量延迟探测" : "批量 IP 检测";
  }
  const missing = nodes.filter((node) => probeState(node.ip_check) !== "success").length;
  $("ip-missing").disabled = !!state.batch || state.probes.size > 0 || missing === 0;
  $("ip-missing").textContent = state.batch?.incompleteOnly ? "补测中…" : `补测 IP（${missing}）`;
  $("probe-stop").hidden = !state.batch;
}

function applyProbeResult(id, kind, result) {
  const node = state.nodes.find((item) => item.id === id);
  if (!node) return false;
  const field = kind === "latency" ? "latency" : "ip_check";
  if (result?.id !== id || !result[field]?.checked_at) throw new Error("检测接口未返回结果");
  const detail = result[field];
  if (!detail.error && (kind === "ip-check" ? !detail.data?.ip_info?.ip : detail.milliseconds == null)) throw new Error("检测接口未返回结果");
  node[field] = detail;
  return !detail.error;
}

export async function probeNode(id, kind) {
  const key = id + ":" + kind;
  const field = kind === "latency" ? "latency" : "ip_check";
  if (state.probes.has(key)) return false;
  const currentSession = state.session;
  const controller = new AbortController();
  state.probes.set(key, controller);
  updateProbeNode(id);
  try {
    const result = await api("/api/nodes/" + encodeURIComponent(id) + "/" + kind, { method: "POST", signal: controller.signal });
    if (currentSession !== state.session) return false;
    return applyProbeResult(id, kind, result);
  } catch (error) {
    if (currentSession === state.session && error.name !== "AbortError" && !error.unauthorized) {
      const node = state.nodes.find((item) => item.id === id);
      if (node) node[field] = { checked_at: new Date().toISOString(), error: error.message };
      if (!state.batch && state.detailID !== id) notify("检测失败：" + error.message, true);
    }
    return false;
  } finally {
    if (currentSession === state.session) {
      state.probes.delete(key);
      updateProbeNode(id);
    }
  }
}

export async function probeFiltered(kind, incompleteOnly = false) {
  if (state.batch || state.probes.size) return;
  const field = kind === "latency" ? "latency" : "ip_check";
  const ids = filteredNodes().filter((node) => !incompleteOnly || probeState(node[field]) !== "success").map((node) => node.id);
  if (!ids.length) return;
  const currentSession = state.session;
  const controller = new AbortController();
  const job = { kind, incompleteOnly, done: 0, failed: 0, stopped: false };
  state.batch = job;
  for (const id of ids) state.probes.set(id + ":" + kind, controller);
  $("probe-progress").textContent = `正在检测 0 / ${ids.length}`;
  renderNodes();
  const finish = (id, result, message) => {
    if (state.batch !== job || state.probes.get(id + ":" + kind) !== controller) return;
    try {
      if (message) throw new Error(message);
      if (!applyProbeResult(id, kind, result)) job.failed++;
    } catch (error) {
      const node = state.nodes.find((item) => item.id === id);
      if (node) node[kind === "latency" ? "latency" : "ip_check"] = { checked_at: new Date().toISOString(), error: error.message };
      job.failed++;
    }
    state.probes.delete(id + ":" + kind);
    job.done++;
    updateProbeNode(id);
    $("probe-progress").textContent = `正在检测 ${job.done} / ${ids.length}`;
  };
  try {
    await api("/api/nodes/probe", { method: "POST", body: JSON.stringify({ ids, kind }), signal: controller.signal }, (item) => finish(item.id, item.node, item.error?.message));
    for (const id of ids) finish(id, null, "检测接口未返回结果");
  } catch (error) {
    if (currentSession === state.session && error.name !== "AbortError" && !error.unauthorized) {
      for (const id of ids) finish(id, null, error.message);
    }
  } finally {
    controller.abort();
    if (state.batch === job) {
      state.batch = null;
      for (const id of ids) if (state.probes.get(id + ":" + kind) === controller) state.probes.delete(id + ":" + kind);
      $("probe-progress").textContent = job.stopped ? `已停止 · ${job.done} / ${ids.length}` : `检测完成 · ${job.done - job.failed} 成功${job.failed ? " / " + job.failed + " 失败" : ""}`;
      updateProbeNode(state.detailID);
    }
  }
}

export function stopProbes() {
  if (state.batch) state.batch.stopped = true;
  for (const controller of state.probes.values()) controller.abort();
}

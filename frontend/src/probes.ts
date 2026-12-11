import { api } from "./api";
import { t } from "./i18n";
import { filteredNodes } from "./nodes";
import { probeControllers, useStore } from "./store";
import type { BatchJob } from "./store";
import type { IPCheckResult, LatencyResult, NodeInfo, ProbeItem, ProbeKind, SpeedResult } from "./types";
import { probeState } from "./utils";

type ProbeResult = LatencyResult | IPCheckResult | SpeedResult;

function fieldOf(kind: ProbeKind): "latency" | "ip_check" | "speed" {
  return kind === "latency" ? "latency" : kind === "ip-check" ? "ip_check" : "speed";
}

function resultField(node: NodeInfo, kind: ProbeKind): ProbeResult | null | undefined {
  return kind === "latency" ? node.latency : kind === "ip-check" ? node.ip_check : node.speed;
}

// Returns false when the probe itself reported a failure; throws when the feed
// item is not a usable result.
function applyProbeResult(id: string, kind: ProbeKind, node?: NodeInfo): boolean {
  const state = useStore.getState();
  const index = state.nodes.findIndex((item) => item.id === id);
  if (index < 0) return false;
  const field = fieldOf(kind);
  const detail = node?.[field];
  if (node?.id !== id || !detail?.checked_at) throw new Error(t("probe.noResult"));
  if (!detail.error && kind === "ip-check" && !(detail as IPCheckResult).data?.ip_info?.ip) throw new Error(t("probe.noResult"));
  if (!detail.error && kind === "latency" && (detail as LatencyResult).milliseconds == null) throw new Error(t("probe.noResult"));
  if (!detail.error && kind === "speed" && (detail as SpeedResult).mbps == null) throw new Error(t("probe.noResult"));
  const nodes = state.nodes.slice();
  nodes[index] = { ...nodes[index], [field]: detail };
  useStore.setState({ nodes });
  return !detail.error;
}

function markFailed(id: string, kind: ProbeKind, message: string) {
  const state = useStore.getState();
  const index = state.nodes.findIndex((node) => node.id === id);
  if (index < 0) return;
  const nodes = state.nodes.slice();
  nodes[index] = { ...nodes[index], [fieldOf(kind)]: { checked_at: new Date().toISOString(), error: message } };
  useStore.setState({ nodes });
}

function setProbeKey(id: string, kind: ProbeKind, controller: AbortController) {
  probeControllers.set(id + ":" + kind, controller);
  useStore.setState((state) => ({ probes: { ...state.probes, [id + ":" + kind]: true } }));
}

function dropProbeKey(id: string, kind: ProbeKind) {
  probeControllers.delete(id + ":" + kind);
  useStore.setState((state) => {
    if (!(id + ":" + kind in state.probes)) return state;
    const probes = { ...state.probes };
    delete probes[id + ":" + kind];
    return { probes };
  });
}

export async function probeNode(id: string, kind: ProbeKind): Promise<boolean> {
  const key = id + ":" + kind;
  if (probeControllers.has(key)) return false;
  const currentSession = useStore.getState().session;
  const controller = new AbortController();
  setProbeKey(id, kind, controller);
  try {
    const node = await api<NodeInfo>("/api/nodes/" + encodeURIComponent(id) + "/" + kind, { method: "POST", signal: controller.signal });
    if (currentSession !== useStore.getState().session) return false;
    return applyProbeResult(id, kind, node ?? undefined);
  } catch (error) {
    if (currentSession === useStore.getState().session && (error as Error).name !== "AbortError" && !(error as { unauthorized?: boolean }).unauthorized) {
      markFailed(id, kind, (error as Error).message);
      if (!useStore.getState().batch && useStore.getState().detailID !== id) {
        useStore.getState().notify(t("probe.failedNotice", { message: (error as Error).message }), true);
      }
    }
    return false;
  } finally {
    if (currentSession === useStore.getState().session) dropProbeKey(id, kind);
  }
}

export async function probeFiltered(kind: ProbeKind) {
  const current = useStore.getState();
  if (current.batch || probeControllers.size) return;
  const ids = filteredNodes(current)
    .filter((node) => probeState(resultField(node, kind)) !== "success")
    .map((node) => node.id);
  await runProbeBatch(kind, ids);
}

// Batch entry point restricted to an explicit id list (the table selection);
// it shares the same batch machinery and progress reporting as probeFiltered.
export async function probeIds(kind: ProbeKind, ids: string[]) {
  const current = useStore.getState();
  if (current.batch || probeControllers.size) return;
  await runProbeBatch(kind, ids);
}

async function runProbeBatch(kind: ProbeKind, ids: string[]) {
  if (!ids.length) return;
  const currentSession = useStore.getState().session;
  const controller = new AbortController();
  const job: BatchJob = { kind, done: 0, failed: 0, stopped: false };
  const probes: Record<string, true> = {};
  for (const id of ids) {
    probeControllers.set(id + ":" + kind, controller);
    probes[id + ":" + kind] = true;
  }
  useStore.setState({ batch: job, probes, probeProgress: t("probe.progress", { done: 0, total: ids.length }) });
  const finish = (id: string, result?: NodeInfo, message?: string) => {
    const state = useStore.getState();
    if (state.batch !== job || probeControllers.get(id + ":" + kind) !== controller) return;
    try {
      if (message) throw new Error(message);
      if (!applyProbeResult(id, kind, result)) job.failed++;
    } catch (error) {
      markFailed(id, kind, (error as Error).message);
      job.failed++;
    }
    dropProbeKey(id, kind);
    job.done++;
    useStore.setState({ probeProgress: t("probe.progress", { done: job.done, total: ids.length }) });
  };
  try {
    await api<ProbeItem>(
      "/api/nodes/probe",
      { method: "POST", body: JSON.stringify({ ids, kind }), signal: controller.signal },
      (item) => finish(item.id, item.node, item.error?.message),
    );
    for (const id of ids) finish(id, undefined, t("probe.noResult"));
  } catch (error) {
    if (
      currentSession === useStore.getState().session &&
      (error as Error).name !== "AbortError" &&
      !(error as { unauthorized?: boolean }).unauthorized
    ) {
      for (const id of ids) finish(id, undefined, (error as Error).message);
    }
  } finally {
    controller.abort();
    const state = useStore.getState();
    if (state.batch === job) {
      for (const id of ids) if (probeControllers.get(id + ":" + kind) === controller) dropProbeKey(id, kind);
      useStore.setState({
        batch: null,
        probeProgress: job.stopped
          ? t("probe.stopped", { done: job.done, total: ids.length })
          : t("probe.done", { success: job.done - job.failed }) + (job.failed ? t("probe.doneFailed", { failed: job.failed }) : ""),
      });
    }
  }
}

import { t } from "./i18n";
import { useStore } from "./store";
import type { Filters, StoreState } from "./store";
import type { NodeInfo } from "./types";
import { connectionValues, countryName, ipReport, isManualImport, nodeLatency, nodeName, nodeScore, probeState, sourceName } from "./utils";

export function filteredNodes(state: StoreState): NodeInfo[] {
  const f = state.filters;
  const query = f.search.trim().toLocaleLowerCase();
  const nodes = state.nodes.filter((node) => {
    if (f.subscription && node.subscription_id !== f.subscription) return false;
    if (f.protocol && node.protocol !== f.protocol) return false;
    const info = ipReport(node)?.ip_info;
    if (f.country && String(info?.country_code || info?.country || "").toUpperCase() !== f.country) return false;
    if (f.latencyStatus && probeState(node.latency) !== f.latencyStatus) return false;
    if (f.ipStatus && probeState(node.ip_check) !== f.ipStatus) return false;
    if (f.latencyMax !== "" && (nodeLatency(node) === null || nodeLatency(node)! > Number(f.latencyMax))) return false;
    if (f.scoreMax !== "" && (nodeScore(node) === null || nodeScore(node)! > Number(f.scoreMax))) return false;
    const searchable = [
      node.name,
      node.username,
      node.protocol,
      sourceName(state, node.subscription_id),
      info?.ip,
      info?.country,
      info?.country_code,
      info?.city,
      countryName(info),
    ]
      .join(" ")
      .toLocaleLowerCase();
    return !query || searchable.includes(query);
  });
  const byName = (a: NodeInfo, b: NodeInfo) => a.name.localeCompare(b.name, "zh-CN", { numeric: true }) || a.id.localeCompare(b.id);
  if (f.sort === "name") nodes.sort(byName);
  if (f.sort.startsWith("latency-") || f.sort.startsWith("score-")) {
    const metric = f.sort.startsWith("latency-") ? nodeLatency : nodeScore;
    const direction = f.sort.endsWith("desc") ? -1 : 1;
    nodes.sort((a, b) => {
      const left = metric(a);
      const right = metric(b);
      if (left === null || right === null) return left === right ? byName(a, b) : left === null ? 1 : -1;
      return (left - right) * direction || byName(a, b);
    });
  }
  return nodes;
}

interface SelectOption {
  value: string;
  label: string;
}

// A filter whose subject disappeared keeps its last label, mirroring the way a
// removed option would have survived in the previous select markup.
const rememberedLabels = new Map<string, string>();

export function filterOptions(entries: [string, string][], selected: string, emptyLabel: string): SelectOption[] {
  if (selected && !entries.some(([value]) => value === selected)) {
    entries = [...entries, [selected, rememberedLabels.get(selected) ?? selected]];
  }
  for (const [value, label] of entries) rememberedLabels.set(value, label);
  return [{ value: "", label: emptyLabel }, ...entries.map(([value, label]) => ({ value, label }))];
}

export function countryOptions(state: StoreState, selected: string): SelectOption[] {
  const countries = new Map<string, string>();
  for (const node of state.nodes) {
    const info = ipReport(node)?.ip_info;
    const key = String(info?.country_code || info?.country || "").toUpperCase();
    if (key) countries.set(key, countryName(info));
  }
  return filterOptions([...countries].sort((a, b) => a[1].localeCompare(b[1], "zh-CN")), selected, t("filter.allCountries"));
}

// Chained-proxy (前置) helpers: a node's detour field names the node whose
// connection is dialed first, so a chain reads this node → target → …. The
// helpers resolve the field against the current node list and treat a missing
// or disabled target as a broken chain.

function detourTarget(state: StoreState, node: NodeInfo): NodeInfo | undefined {
  return node.detour ? state.nodes.find((item) => item.id === node.detour) : undefined;
}

// Broken = a detour is set but its target is gone from the list or disabled.
export function detourBroken(state: StoreState, node: NodeInfo): boolean {
  if (!node.detour) return false;
  const target = detourTarget(state, node);
  return !target || !target.enabled;
}

// The chain in traffic order — relays first, this node (the exit) last — as
// display names. Unresolvable ids render as themselves and an already-visited
// id (a cyclic map) stops the walk, so the join can never loop forever.
export function detourChainText(state: StoreState, node: NodeInfo): string {
  if (!node.detour) return "";
  const byID = new Map(state.nodes.map((item) => [item.id, item]));
  const names: string[] = [nodeName(state, node)];
  const seen = new Set<string>([node.id]);
  let nextID: string | undefined = node.detour;
  while (nextID) {
    const next = byID.get(nextID);
    names.push(next ? nodeName(state, next) : nextID);
    if (!next || seen.has(next.id)) break;
    seen.add(next.id);
    nextID = next.detour;
  }
  // The walk collects relays outward from this node; traffic flows the other
  // way, so the exit renders last.
  return names.reverse().join(" → ");
}

// Node ids that must not become `node`'s detour target: their own detour chain
// already reaches the node, so linking to them would close a cycle. Disabled
// candidates are filtered out of the options separately.
export function detourCycleTargets(state: StoreState, node: NodeInfo): Set<string> {
  const byID = new Map(state.nodes.map((item) => [item.id, item]));
  const excluded = new Set<string>([node.id]);
  for (const candidate of state.nodes) {
    if (candidate.id === node.id || !candidate.detour) continue;
    const seen = new Set<string>();
    let nextID: string | undefined = candidate.detour;
    while (nextID && !seen.has(nextID)) {
      if (nextID === node.id) {
        excluded.add(candidate.id);
        break;
      }
      seen.add(nextID);
      nextID = byID.get(nextID)?.detour;
    }
  }
  return excluded;
}

// Enabled nodes offered as detour targets, minus every id in `exclude` (the
// node itself plus its cycle targets for the drawer, the selection for the
// batch modal — the backend validates again either way).
export function detourTargetOptions(state: StoreState, exclude: Set<string>): NodeInfo[] {
  return state.nodes.filter((node) => node.enabled && !exclude.has(node.id));
}

export async function exportNodes(format: "csv" | "txt" | "json") {
  const state = useStore.getState();
  const nodes = filteredNodes(state);
  if (!nodes.length) return;
  try {
    const rows = nodes.map((node) => {
      const subscription = state.subscriptions.find((item) => item.id === node.subscription_id);
      return {
        ...node,
        subscription_name: sourceName(state, node.subscription_id),
        // Manual imports have no fetch source; exporting their "manual:<id>"
        // pseudo URL would only confuse the file's consumers.
        subscription_url: subscription && !isManualImport(subscription.url) ? subscription.url : "",
        socks5: connectionValues(node, state.socksAddress, state.socksPassword, state.config?.socks_password).link,
      };
    });
    let content: string;
    let mime: string;
    if (format === "txt") {
      content = rows.map((row) => row.socks5).join("\n") + "\n";
      mime = "text/plain";
    } else if (format === "json") {
      content = JSON.stringify(rows, null, 2) + "\n";
      mime = "application/json";
    } else {
      type Row = (typeof rows)[number];
      const fields: [string, (node: Row) => unknown][] = [
        [t("export.field.name"), (node) => node.name],
        [t("export.field.username"), (node) => node.username],
        [t("export.field.subscription"), (node) => node.subscription_name],
        [t("export.field.subscriptionUrl"), (node) => node.subscription_url],
        [t("export.field.protocol"), (node) => node.protocol],
        [t("export.field.socks"), (node) => node.socks5],
        [t("export.field.exitIP"), (node) => ipReport(node)?.ip_info?.ip],
        [t("export.field.country"), (node) => countryName(ipReport(node)?.ip_info)],
        [t("export.field.city"), (node) => ipReport(node)?.ip_info?.city],
        [t("export.field.latency"), nodeLatency],
        [t("export.field.score"), nodeScore],
        [t("export.field.verdict"), (node) => ipReport(node)?.verdict],
        [t("export.field.reputation"), (node) => ipReport(node)?.reputation],
        [t("export.field.latencyTime"), (node) => node.latency?.checked_at],
        [t("export.field.latencyError"), (node) => node.latency?.error],
        [t("export.field.ipTime"), (node) => node.ip_check?.checked_at],
        [t("export.field.ipError"), (node) => node.ip_check?.error],
      ];
      const csv = (value: unknown) => '"' + String(value ?? "").replace(/"/g, '""') + '"';
      content =
        "﻿" +
        [
          fields.map(([label]) => csv(label)).join(","),
          ...rows.map((node) => fields.map(([, value]) => csv(value(node))).join(",")),
        ].join("\r\n") +
        "\r\n";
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
    state.notify(t("notice.exported", { count: rows.length }));
  } catch (error) {
    state.notify(t("notice.exportFailed", { message: (error as Error).message }), true);
  }
}


export const extraFilterKeys: (keyof Filters)[] = ["protocol", "country", "latencyStatus", "ipStatus", "latencyMax", "scoreMax"];

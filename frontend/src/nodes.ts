import { useStore } from "./store";
import type { Filters, StoreState } from "./store";
import type { NodeInfo } from "./types";
import { connectionValues, countryName, ipReport, nodeLatency, nodeScore, probeState, sourceName } from "./utils";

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

export interface SelectOption {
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
  return filterOptions([...countries].sort((a, b) => a[1].localeCompare(b[1], "zh-CN")), selected, "全部地区");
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
        subscription_url: subscription?.url || "",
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
        ["节点名称", (node) => node.name],
        ["用户名", (node) => node.username],
        ["订阅", (node) => node.subscription_name],
        ["订阅链接", (node) => node.subscription_url],
        ["协议", (node) => node.protocol],
        ["SOCKS5 链接", (node) => node.socks5],
        ["出口 IP", (node) => ipReport(node)?.ip_info?.ip],
        ["国家/地区", (node) => countryName(ipReport(node)?.ip_info)],
        ["城市", (node) => ipReport(node)?.ip_info?.city],
        ["延迟(ms)", nodeLatency],
        ["评分", nodeScore],
        ["风险结论", (node) => ipReport(node)?.verdict],
        ["信誉", (node) => ipReport(node)?.reputation],
        ["延迟检测时间", (node) => node.latency?.checked_at],
        ["延迟错误", (node) => node.latency?.error],
        ["IP 检测时间", (node) => node.ip_check?.checked_at],
        ["IP 检测错误", (node) => node.ip_check?.error],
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
    state.notify(`已导出 ${rows.length} 个节点`);
  } catch (error) {
    state.notify("导出失败：" + (error as Error).message, true);
  }
}

export const sortOptions: SelectOption[] = [
  { value: "", label: "默认排序" },
  { value: "name", label: "名称排序" },
  { value: "latency-asc", label: "延迟从低到高" },
  { value: "latency-desc", label: "延迟从高到低" },
  { value: "score-asc", label: "评分从低到高" },
  { value: "score-desc", label: "评分从高到低" },
];

export const extraFilterKeys: (keyof Filters)[] = ["protocol", "country", "latencyStatus", "ipStatus", "latencyMax", "scoreMax"];

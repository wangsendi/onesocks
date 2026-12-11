// The node detail drawer: a maskless right-side panel over the nodes table, so
// the table stays visible and clickable while one node's connection data and
// probe results are on screen. Clicking 详情 on another row swaps the content
// in place, and prev/next (buttons or ArrowLeft/ArrowRight) walks the currently
// filtered list for fast node-to-node comparison.

import { LeftOutlined, RightOutlined } from "@ant-design/icons";
import { Button, Collapse, Descriptions, Drawer, Flex, Input, Segmented, Space, Typography, theme } from "antd";
import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { t } from "../i18n";
import type { MsgKey } from "../i18n";
import { detourBroken, detourChainText, detourCycleTargets, filteredNodes } from "../nodes";
import { probeNode } from "../probes";
import { useStore } from "../store";
import type { IPInfo, IPReport } from "../types";
import { connectionValues, copyText, countryName, dateTime, ipReport, nodeName, probePending, scoreText, sourceName } from "../utils";
import { DetourSelect, LabeledField, MetricText, NodeMetricCell, ProtocolTag } from "./ui";
import type { MetricTone } from "./ui";

const verdictKeys: Record<string, MsgKey> = {
  clean: "verdict.clean",
  suspicious: "verdict.suspicious",
  vpn_likely: "verdict.vpnLikely",
  vpn_detected: "verdict.vpnDetected",
};

const reputationKeys: Record<string, MsgKey> = { allowlist: "reputation.allowlist", greylist: "reputation.greylist", blocklist: "reputation.blocklist" };

const flagEntries: [keyof IPReport, MsgKey][] = [
  ["is_vpn", "flag.vpn"],
  ["is_proxy", "flag.proxy"],
  ["is_tor", "flag.tor"],
  ["is_relay", "flag.relay"],
  ["is_hosting", "flag.hosting"],
  ["is_crawler", "flag.crawler"],
  ["is_satellite", "flag.satellite"],
];

function detailValue(value: unknown): string {
  return value === undefined || value === null || value === "" ? "—" : String(value);
}

// Tone of the inline risk score, following the probe verdict the same way the
// table cells do.
function verdictTone(verdict?: string): MetricTone | undefined {
  if (verdict === "suspicious") return "warning";
  if (verdict === "vpn_likely" || verdict === "vpn_detected") return "danger";
  return "success";
}

function DescriptionsBlock({ entries }: { entries: [string, unknown][] }) {
  return (
    <Descriptions
      column={1}
      size="small"
      items={entries.map(([label, value]) => ({
        key: label,
        label: <Typography.Text style={{ fontSize: 12 }}>{label}</Typography.Text>,
        children: <Typography.Text style={{ fontSize: 12, textAlign: "right" }}>{detailValue(value)}</Typography.Text>,
      }))}
    />
  );
}

// One bordered-off group inside the drawer body: a small subtitle over its
// content, separated from the previous group by a hairline.
function Section({ title, children }: { title: string; children: ReactNode }) {
  const { token } = theme.useToken();
  return (
    <section aria-label={title} style={{ marginTop: 24, paddingTop: 18, borderTop: "1px solid " + token.colorBorderSecondary }}>
      <Typography.Text strong style={{ fontSize: 13 }}>
        {title}
      </Typography.Text>
      <div style={{ marginTop: 14 }}>{children}</div>
    </section>
  );
}

// One label-over-value cell of the summary strip; cells after the first carry
// a divider on their inline start.
function SummaryCell({ label, first, children }: { label: string; first?: boolean; children: ReactNode }) {
  const { token } = theme.useToken();
  return (
    <div
      style={{
        flex: "1 1 0",
        minWidth: 0,
        paddingInlineStart: first ? 0 : 14,
        borderInlineStart: first ? undefined : "1px solid " + token.colorBorderSecondary,
        display: "flex",
        flexDirection: "column",
        gap: 5,
      }}
    >
      <Typography.Text type="secondary" style={{ fontSize: 11 }}>
        {label}
      </Typography.Text>
      {children}
    </div>
  );
}

// The exit IP in code style; an empty value stays a plain muted dash instead
// of a boxed <code> glyph.
function ExitIP({ ip, pending }: { ip: string; pending?: boolean }) {
  if (pending) {
    return (
      <Typography.Text type="secondary" style={{ fontSize: 13 }}>
        {t("probe.running")}
      </Typography.Text>
    );
  }
  if (!ip) {
    return (
      <Typography.Text type="secondary" style={{ fontSize: 13 }}>
        —
      </Typography.Text>
    );
  }
  return (
    <Typography.Text code style={{ fontSize: 13 }}>
      {ip}
    </Typography.Text>
  );
}

// One label / value line of the inline probe results; values align right and
// truncate with a tooltip so long region names never wrap the row.
function ResultRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <Flex align="center" justify="space-between" gap={12} style={{ padding: "7px 0" }}>
      <Typography.Text type="secondary" style={{ fontSize: 12, flexShrink: 0 }}>
        {label}
      </Typography.Text>
      <div style={{ minWidth: 0, textAlign: "end" }}>{children}</div>
    </Flex>
  );
}

// Step to the previous/next node of the currently filtered list; a no-op at
// the ends or when the open node is filtered out.
function stepDetail(delta: number): void {
  const state = useStore.getState();
  const list = filteredNodes(state);
  const target = list[list.findIndex((item) => item.id === state.detailID) + delta];
  if (target) state.openDetail(target.id);
}

export default function NodeDetailDrawer() {
  const state = useStore();
  const { token } = theme.useToken();
  const node = state.nodes.find((item) => item.id === state.detailID);
  const filtered = filteredNodes(state);
  const index = node ? filtered.findIndex((item) => item.id === node.id) : -1;
  const hasPrevious = index > 0;
  const hasNext = index >= 0 && index + 1 < filtered.length;

  const [hint, setHint] = useState<{ message: string; failed: boolean } | null>(null);
  // The pending detour pick of the 前置 section; it resets with the node.
  const [detourPick, setDetourPick] = useState("");
  const usernameRef = useRef<{ nativeElement: HTMLInputElement | null } | null>(null);

  // The copy hint belongs to one rendered node and clears on any change to it.
  useEffect(() => {
    setHint(null);
  }, [state.detailID, state.format]);

  // So does an unapplied detour pick — keeping it across nodes would make the
  // next 设置前置 hit a target chosen for the previous node.
  useEffect(() => {
    setDetourPick("");
  }, [state.detailID]);

  // Stepping resets the scroll so a tall diagnostics panel on the previous node
  // doesn't land the next one mid-section.
  useEffect(() => {
    const body = document.querySelector<HTMLElement>(".ant-drawer-open .ant-drawer-body");
    if (body) body.scrollTop = 0;
  }, [node?.id]);

  // Arrow keys walk the filtered list while the drawer is open; text entry
  // (inputs, textareas, selects, editors) keeps the plain cursor behaviour.
  const open = Boolean(node);
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || (event.key !== "ArrowLeft" && event.key !== "ArrowRight")) return;
      const target = event.target as HTMLElement | null;
      if (target && (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName))) return;
      event.preventDefault();
      stepDetail(event.key === "ArrowLeft" ? -1 : 1);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open]);

  const setHintState = (message: string, failed: boolean) => setHint({ message, failed });

  if (!node) {
    return <Drawer open={false} placement="right" width={520} mask={false} destroyOnHidden />;
  }

  // Chained-proxy (前置) state of the open node: the display chain, whether the
  // target is still usable, and the ids the picker must not offer (the node
  // itself plus any candidate whose chain loops back here).
  const chain = detourChainText(state, node);
  const chainBroken = detourBroken(state, node);
  const detourExclude = detourCycleTargets(state, node);
  const applyDetour = async () => {
    if (!detourPick) return;
    const ok = await useStore.getState().setNodesDetour([node.id], detourPick);
    if (ok) setDetourPick("");
  };
  const clearDetour = () => void useStore.getState().setNodesDetour([node.id], "");

  const latencyPending = probePending(state, node.id, "latency");
  const ipPending = probePending(state, node.id, "ip-check");
  const speedPending = probePending(state, node.id, "speed");
  const latency = node.latency;
  const check = node.ip_check;
  const speed = node.speed;
  const report = ipReport(node);
  const data = check?.error ? null : (check?.data ?? null);
  const info: IPInfo = data?.ip_info || {};
  const signals = data?.signals || [];
  const line = "1px solid " + token.colorBorderSecondary;
  const verdict = verdictKeys[data?.verdict ?? ""];
  const reputation = reputationKeys[data?.reputation ?? ""];
  // Runtime health label from the feed; the backend currently only ever sends
  // "unknown", which stays hidden instead of reading like a real status.
  const health = node.health && node.health !== "unknown" ? node.health : "";
  const exitIP = info.ip || "";
  const password = state.socksPassword || state.config?.socks_password || "anything";
  // Speed test tone follows the probe verdict conventions of the other cells:
  // failure is danger, a measured rate is success, everything else stays muted.
  const speedTone: MetricTone | undefined = speedPending ? "secondary" : speed?.error ? "danger" : speed?.mbps != null ? "success" : "secondary";
  const speedText = speed?.mbps != null ? speed.mbps.toFixed(1) + " Mbps" : "—";

  let preview = "";
  let previewError = "";
  try {
    preview = connectionValues(node, state.socksAddress, state.socksPassword, state.config?.socks_password)[state.format];
  } catch (error) {
    previewError = (error as Error).message;
  }

  const fieldEntries: [string, unknown][] = [
    [t("field.verdict"), verdict ? t(verdict) + "（" + data?.verdict + "）" : data?.verdict],
    [t("field.reputation"), reputation ? t(reputation) + "（" + data?.reputation + "）" : data?.reputation],
    [t("field.confidence"), data?.confidence],
    [t("field.country"), [info.country, info.country_code].filter(Boolean).join(" / ")],
    [t("field.city"), info.city],
    [t("field.coords"), info.lat != null && info.lon != null ? info.lat + ", " + info.lon : null],
    [t("field.asn"), info.asn],
    [t("field.org"), info.org],
    [t("field.isp"), info.isp],
    [t("field.netType"), info.type],
    [t("field.vpnSources"), info.vpn_provider_sources?.join("、")],
    [t("field.isVpn"), info.is_vpn == null ? null : info.is_vpn ? t("field.yes") : t("field.no")],
    [t("field.isProxy"), info.is_proxy == null ? null : info.is_proxy ? t("field.yes") : t("field.no")],
    [t("field.abuse"), info.abuse_contact],
    [t("field.prefix"), info.prefix],
    [t("field.prefixHolder"), info.prefix_holder],
    [t("field.mode"), data?.mode || "full"],
    [t("field.requestID"), data?.request_id],
    [t("export.field.latencyTime"), latency?.checked_at ? dateTime(latency.checked_at) : null],
    [t("export.field.ipTime"), check?.checked_at ? dateTime(check.checked_at) : null],
  ];

  return (
    <Drawer
      open={open}
      onClose={() => useStore.getState().closeDetail()}
      placement="right"
      width={520}
      mask={false}
      destroyOnHidden
      // Header: name + protocol chip on the first line, source and the optional
      // runtime health below, each clipped to a single line.
      title={
        <div style={{ minWidth: 0 }}>
          <Flex align="center" gap={8} style={{ minWidth: 0 }}>
            <Typography.Text strong ellipsis={{ tooltip: nodeName(state, node) }} style={{ fontSize: 16, minWidth: 0, flex: "0 1 auto" }}>
              {nodeName(state, node)}
            </Typography.Text>
            <ProtocolTag label={node.protocol.toUpperCase()} />
          </Flex>
          <Typography.Text
            type="secondary"
            ellipsis={{ tooltip: sourceName(state, node.subscription_id) }}
            style={{ display: "block", fontSize: 12, marginTop: 4 }}
          >
            {sourceName(state, node.subscription_id)}
          </Typography.Text>
          {health && (
            <Typography.Text type="secondary" style={{ display: "block", fontSize: 12, marginTop: 2 }}>
              {t("detail.health") + " · " + health}
            </Typography.Text>
          )}
        </div>
      }
      footer={
        <Flex align="center" justify="space-between" gap={8}>
          <Button size="small" icon={<LeftOutlined />} disabled={!hasPrevious} onClick={() => stepDetail(-1)}>
            {t("detail.prev")}
          </Button>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {index >= 0 ? index + 1 + " / " + filtered.length : "—"}
          </Typography.Text>
          <Button size="small" icon={<RightOutlined />} iconPosition="end" disabled={!hasNext} onClick={() => stepDetail(1)}>
            {t("detail.next")}
          </Button>
        </Flex>
      }
      styles={{ header: { paddingBlock: 14 }, body: { paddingBlock: 16 }, footer: { paddingBlock: 10 } }}
    >
      <Flex align="stretch" style={{ background: token.colorFillQuaternary, borderRadius: token.borderRadiusLG, padding: "10px 16px" }}>
        <SummaryCell first label={t("col.latency")}>
          <NodeMetricCell state={state} node={node} kind="latency" />
        </SummaryCell>
        <SummaryCell label={t("col.score")}>
          <NodeMetricCell state={state} node={node} kind="ip-check" />
        </SummaryCell>
        <SummaryCell label={t("diag.ipTitle")}>
          <ExitIP ip={exitIP} pending={ipPending} />
        </SummaryCell>
        {node.detour && (
          <SummaryCell label={t("chain.title")}>
            {chainBroken ? (
              <Typography.Text type="warning" style={{ fontSize: 13 }}>
                {t("chain.unavailableShort")}
              </Typography.Text>
            ) : (
              <Typography.Text type="secondary" ellipsis={{ tooltip: t("chain.tooltip", { chain }) }} style={{ fontSize: 13, maxWidth: "100%" }}>
                {chain}
              </Typography.Text>
            )}
          </SummaryCell>
        )}
      </Flex>

      <Section title={t("detail.tabConnection")}>
        <LabeledField label={t("detail.username")}>
          <Space.Compact block>
            <Input ref={usernameRef as never} value={node.username} readOnly spellCheck={false} style={{ fontFamily: "ui-monospace, monospace", fontSize: 12 }} />
            <Button type="text" onClick={() => copyText(node.username, t("label.username"), setHintState)}>
              {t("detail.copy")}
            </Button>
          </Space.Compact>
        </LabeledField>
        <Typography.Text type="secondary" style={{ display: "block", marginTop: 10, fontSize: 12, overflowWrap: "anywhere" }}>
          {t("detail.endpoints", { address: state.socksAddress, password })}
        </Typography.Text>
        <Flex justify="space-between" align="center" gap={8} style={{ margin: "18px 0 8px" }}>
          <Segmented
            size="small"
            value={state.format}
            options={[
              { label: t("detail.formatLink"), value: "link" },
              { label: "curl", value: "curl" },
            ]}
            onChange={(value) => useStore.getState().setFormat(value as "link" | "curl")}
          />
          <Button size="small" disabled={!preview} onClick={() => copyText(preview, state.format === "link" ? t("label.socksLink") : t("label.curlCommand"), setHintState)}>
            {state.format === "link" ? t("detail.copyLink") : t("detail.copyCurl")}
          </Button>
        </Flex>
        <div style={{ padding: "5px 10px", borderRadius: token.borderRadius, background: token.colorFillQuaternary, overflow: "hidden" }}>
          <Typography.Text code ellipsis={{ tooltip: preview }} style={{ fontFamily: "ui-monospace, monospace", fontSize: 12, maxWidth: "100%" }}>
            {preview || "—"}
          </Typography.Text>
        </div>
        {previewError && (
          <Typography.Text type="danger" role="status" style={{ display: "block", marginTop: 10, fontSize: 12, overflowWrap: "anywhere" }}>
            {previewError}
          </Typography.Text>
        )}
        {hint && (
          <Typography.Text role="status" type={hint.failed ? "danger" : "secondary"} style={{ display: "block", marginTop: 8, fontSize: 12 }}>
            {hint.message}
          </Typography.Text>
        )}
      </Section>

      <Section title={t("chain.title")}>
        {node.detour ? (
          <Flex align="center" justify="space-between" gap={8} style={{ minWidth: 0 }}>
            {chainBroken ? (
              <Typography.Text type="warning" style={{ fontSize: 12 }}>
                {t("chain.unavailable")}
              </Typography.Text>
            ) : (
              <Typography.Text ellipsis={{ tooltip: t("chain.tooltip", { chain }) }} style={{ fontSize: 12, minWidth: 0 }}>
                {chain}
              </Typography.Text>
            )}
            <Button size="small" disabled={state.busy} onClick={clearDetour}>
              {t("chain.clear")}
            </Button>
          </Flex>
        ) : (
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {t("chain.none")}
          </Typography.Text>
        )}
        <Flex align="center" gap={8} style={{ marginTop: node.detour ? 12 : 0 }}>
          <DetourSelect state={state} exclude={detourExclude} value={detourPick} onChange={setDetourPick} />
          <Button size="small" disabled={!detourPick || state.busy} onClick={() => void applyDetour()}>
            {t("chain.set")}
          </Button>
        </Flex>
      </Section>

      <Section title={t("detail.tabDiagnostics")}>
        <Space size={8}>
          <Button disabled={latencyPending} onClick={() => void probeNode(node.id, "latency")}>
            {latencyPending ? t("probe.running") : t("diag.latencyProbe")}
          </Button>
          <Button type="primary" disabled={ipPending} onClick={() => void probeNode(node.id, "ip-check")}>
            {ipPending ? t("probe.running") : t("diag.ipCheck")}
          </Button>
          <Button disabled={speedPending} onClick={() => void probeNode(node.id, "speed")}>
            {speedPending ? t("probe.speedRunning") : t("probe.speed")}
          </Button>
        </Space>
        <div style={{ marginTop: 8 }}>
          <ResultRow label={t("diag.ipTitle")}>
            <ExitIP ip={exitIP} pending={ipPending} />
          </ResultRow>
          <ResultRow label={t("col.region")}>
            <Typography.Text ellipsis={{ tooltip: [countryName(info), info.city].filter(Boolean).join(" · ") }} style={{ fontSize: 13, maxWidth: "100%" }}>
              {[countryName(info), info.city].filter(Boolean).join(" · ") || "—"}
            </Typography.Text>
          </ResultRow>
          <ResultRow label={t("col.score")}>
            <MetricText tone={data ? verdictTone(data.verdict) : "secondary"}>{scoreText(report)}</MetricText>
            {verdict && (
              <Typography.Text type="secondary" style={{ fontSize: 12, marginInlineStart: 8 }}>
                {t(verdict)}
              </Typography.Text>
            )}
          </ResultRow>
          <ResultRow label={t("detail.checkedAt")}>
            <Typography.Text type="secondary" style={{ fontSize: 13 }}>
              {check?.checked_at ? dateTime(check.checked_at) : latency?.checked_at ? dateTime(latency.checked_at) : t("diag.untested")}
            </Typography.Text>
          </ResultRow>
          <ResultRow label={t("diag.speed")}>
            <MetricText tone={speedTone} title={speedPending ? undefined : speed?.error || undefined}>
              {speedPending ? t("probe.speedRunning") : speedText}
            </MetricText>
          </ResultRow>
          <ResultRow label={t("diag.speedCheckedAt")}>
            <Typography.Text type="secondary" style={{ fontSize: 13 }}>
              {speed?.checked_at ? dateTime(speed.checked_at) : t("diag.untested")}
            </Typography.Text>
          </ResultRow>
        </div>
        {check?.error && !ipPending && (
          <Typography.Text type="danger" role="status" style={{ display: "block", marginTop: 6, fontSize: 12, overflowWrap: "anywhere" }}>
            {check.error}
          </Typography.Text>
        )}
        {latency?.error && !latencyPending && (
          <Typography.Text type="danger" role="status" style={{ display: "block", marginTop: 6, fontSize: 12, overflowWrap: "anywhere" }}>
            {latency.error}
          </Typography.Text>
        )}
        {speed?.error && !speedPending && (
          <Typography.Text type="danger" role="status" style={{ display: "block", marginTop: 6, fontSize: 12, overflowWrap: "anywhere" }}>
            {speed.error}
          </Typography.Text>
        )}
        {data && (
          <Collapse
            style={{ marginTop: 14 }}
            items={[
              {
                key: "detail",
                label: t("detail.diagnosticsDetail"),
                children: (
                  <>
                    <DescriptionsBlock entries={fieldEntries} />
                    <Typography.Title level={5} style={{ margin: "24px 0 0" }}>
                      {t("diag.flags")}
                    </Typography.Title>
                    <DescriptionsBlock
                      entries={flagEntries.map(([key, label]) => [t(label), data[key] == null ? null : data[key] ? t("field.yes") : t("field.no")])}
                    />
                    <Typography.Title level={5} style={{ margin: "24px 0 0" }}>
                      {t("diag.signals")}
                    </Typography.Title>
                    <div>
                      {signals.map((signal, signalIndex) => (
                        <div key={signalIndex} style={{ padding: "14px 0", borderBottom: line, fontSize: 12, overflowWrap: "anywhere" }}>
                          <Typography.Text style={{ fontWeight: 500 }}>{signal.type}</Typography.Text>
                          <Typography.Text type="secondary" style={{ display: "block", marginTop: 4 }}>
                            {(signal.matched ? t("signal.matched") : t("signal.unmatched")) +
                              " · " +
                              t("signal.weight", { weight: signal.weight ?? t("signal.weightMissing") })}
                          </Typography.Text>
                          <Typography.Paragraph type="secondary" style={{ marginTop: 8, marginBottom: 0, lineHeight: 1.7 }}>
                            {signal.detail || "—"}
                          </Typography.Paragraph>
                        </div>
                      ))}
                      {signals.length === 0 && (
                        <Typography.Text type="secondary" style={{ fontSize: 12, marginTop: 14, display: "block" }}>
                          —
                        </Typography.Text>
                      )}
                    </div>
                  </>
                ),
              },
              {
                key: "raw",
                label: t("diag.raw"),
                children: (
                  <pre style={{ margin: 0, whiteSpace: "pre-wrap", overflowWrap: "anywhere", fontSize: 11, fontFamily: "ui-monospace, monospace" }}>
                    {JSON.stringify(data, null, 2)}
                  </pre>
                ),
              },
            ]}
          />
        )}
      </Section>
    </Drawer>
  );
}

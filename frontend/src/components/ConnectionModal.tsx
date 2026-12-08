import { Button, Collapse, Descriptions, Flex, Input, Modal, Segmented, Space, Tabs, Typography } from "antd";
import { useEffect, useRef, useState } from "react";
import { theme } from "antd";
import { t } from "../i18n";
import type { MsgKey } from "../i18n";
import { probeNode } from "../probes";
import { useStore } from "../store";
import type { DetailPage } from "../store";
import type { IPInfo, IPReport, NodeInfo } from "../types";
import { connectionValues, copyText, countryName, dateTime, nodeName, probePending, scoreText, sourceName } from "../utils";
import { LabeledField, NodeMetricCell, ProtocolTag } from "./ui";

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

function DescriptionsBlock({ entries }: { entries: [string, unknown][] }) {
  return (
    <Descriptions
      column={1}
      size="small"
      style={{ marginTop: 18 }}
      items={entries.map(([label, value]) => ({
        key: label,
        label: <Typography.Text style={{ fontSize: 12 }}>{label}</Typography.Text>,
        children: <Typography.Text style={{ fontSize: 12, textAlign: "right" }}>{detailValue(value)}</Typography.Text>,
      }))}
    />
  );
}

function Diagnostics({ node }: { node: NodeInfo }) {
  const state = useStore();
  const { token } = theme.useToken();
  const latencyPending = probePending(state, node.id, "latency");
  const ipPending = probePending(state, node.id, "ip-check");
  const latency = node.latency;
  const check = node.ip_check;
  const data = check?.error ? null : (check?.data ?? null);
  const info: IPInfo = data?.ip_info || {};
  const signals = data?.signals || [];
  const line = "1px solid " + token.colorBorderSecondary;
  const verdict = verdictKeys[data?.verdict ?? ""];
  const reputation = reputationKeys[data?.reputation ?? ""];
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
  ];
  return (
    <div>
      <Space size={8}>
        <Button disabled={latencyPending} onClick={() => void probeNode(node.id, "latency")}>
          {latencyPending ? t("probe.running") : t("diag.latencyProbe")}
        </Button>
        <Button type="primary" disabled={ipPending} onClick={() => void probeNode(node.id, "ip-check")}>
          {ipPending ? t("probe.running") : t("diag.ipCheck")}
        </Button>
      </Space>
      <section style={{ marginTop: 28, paddingTop: 22, borderTop: line }}>
        <Flex justify="space-between" align="center" gap={8}>
          <Typography.Text strong style={{ fontSize: 15 }}>
            {t("diag.latencyTitle")}
          </Typography.Text>
          {latency && (
            <Typography.Text type="secondary" style={{ fontSize: 11 }}>
              {dateTime(latency.checked_at)}
            </Typography.Text>
          )}
        </Flex>
        <Typography.Text
          type={latency?.error ? "danger" : undefined}
          style={{ display: "block", marginTop: 14, fontSize: latency?.error ? 13 : 24, fontWeight: latency?.error ? 400 : 600, overflowWrap: "anywhere" }}
        >
          {latencyPending ? t("probe.running") : latency?.error || (latency?.milliseconds != null ? latency.milliseconds + " ms" : t("diag.untested"))}
        </Typography.Text>
      </section>
      <section style={{ marginTop: 28, paddingTop: 22, borderTop: line }}>
        <Flex justify="space-between" align="center" gap={8}>
          <Typography.Text strong style={{ fontSize: 15 }}>
            {t("diag.ipTitle")}
          </Typography.Text>
          {check && (
            <Typography.Text type="secondary" style={{ fontSize: 11 }}>
              {dateTime(check.checked_at)}
            </Typography.Text>
          )}
        </Flex>
        {(!data || ipPending) && (
          <Typography.Text
            type={check?.error && !ipPending ? "danger" : "secondary"}
            style={{ display: "block", marginTop: 20, fontSize: 13, overflowWrap: "anywhere" }}
          >
            {ipPending ? t("probe.running") : check?.error || t("diag.untested")}
          </Typography.Text>
        )}
        {data && (
          <>
            <div style={{ marginTop: 18, overflowWrap: "anywhere" }}>
              <Typography.Text strong style={{ fontSize: 23, fontFamily: "ui-monospace, monospace" }}>
                {info.ip || "—"}
              </Typography.Text>
              <Typography.Text type="secondary" style={{ display: "block", fontSize: 13, marginTop: 4 }}>
                {[countryName(info), info.city].filter(Boolean).join(" · ")}
              </Typography.Text>
            </div>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                columnGap: 16,
                marginTop: 20,
                padding: "14px 16px",
                borderRadius: token.borderRadiusLG,
                background: token.colorFillQuaternary,
                fontSize: 13,
              }}
            >
              <Typography.Text style={{ fontSize: 30, lineHeight: 1.2 }}>{scoreText(data)}</Typography.Text>
              <Typography.Text style={{ fontSize: 13 }}>{t("diag.score")}</Typography.Text>
            </div>
            <DescriptionsBlock entries={fieldEntries} />
            <Typography.Title level={5} style={{ margin: "26px 0 0" }}>
              {t("diag.flags")}
            </Typography.Title>
            <DescriptionsBlock
              entries={flagEntries.map(([key, label]) => [t(label), data[key] == null ? null : data[key] ? t("field.yes") : t("field.no")])}
            />
            <Typography.Title level={5} style={{ margin: "26px 0 0" }}>
              {t("diag.signals")}
            </Typography.Title>
            <div>
              {signals.map((signal, index) => (
                <div key={index} style={{ padding: "14px 0", borderBottom: line, fontSize: 12, overflowWrap: "anywhere" }}>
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
            <Collapse
              style={{ marginTop: 26 }}
              items={[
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
          </>
        )}
      </section>
    </div>
  );
}

export default function ConnectionModal() {
  const state = useStore();
  const { token } = theme.useToken();
  const node = state.nodes.find((item) => item.id === state.detailID);
  const [hint, setHint] = useState<{ message: string; failed: boolean } | null>(null);
  const previewRef = useRef<{ nativeElement: HTMLTextAreaElement | null } | null>(null);
  const usernameRef = useRef<{ nativeElement: HTMLInputElement | null } | null>(null);

  // The hint belongs to one rendered preview and clears on any change to it.
  useEffect(() => {
    setHint(null);
  }, [state.detailID, state.detailPage, state.format, state.socksAddress, state.socksPassword]);

  const setHintState = (message: string, failed: boolean) => setHint({ message, failed });

  let preview = "";
  let previewError = "";
  if (node) {
    try {
      preview = connectionValues(node, state.socksAddress, state.socksPassword, state.config?.socks_password)[state.format];
    } catch (error) {
      previewError = (error as Error).message;
    }
  }

  return (
    <Modal
      title={t("detail.title")}
      open={Boolean(node)}
      onCancel={() => useStore.getState().closeDetail()}
      footer={null}
      width={720}
      centered
      maskClosable={false}
      keyboard={!state.busy}
      destroyOnHidden
    >
      {node && (
        <>
          <div style={{ paddingBlock: "16px 14px", borderBottom: "1px solid " + token.colorBorderSecondary }}>
            <Typography.Title level={4} style={{ margin: 0, overflowWrap: "anywhere" }}>
              {nodeName(state, node)}
            </Typography.Title>
            <Flex wrap align="center" gap={10} style={{ marginTop: 10 }}>
              <ProtocolTag label={node.protocol.toUpperCase()} />
              <Typography.Text
                type="secondary"
                ellipsis={{ tooltip: sourceName(state, node.subscription_id) }}
                style={{ fontSize: 12, minWidth: 0, maxWidth: 240 }}
              >
                {sourceName(state, node.subscription_id)}
              </Typography.Text>
              <Flex wrap align="center" gap={14} style={{ marginInlineStart: "auto" }}>
                <NodeMetricCell state={state} node={node} kind="latency" label={t("col.latency")} />
                <NodeMetricCell state={state} node={node} kind="ip-check" label={t("col.score")} />
              </Flex>
            </Flex>
          </div>
          <Tabs
            activeKey={state.detailPage}
            onChange={(key) => useStore.getState().setDetailPage(key as DetailPage)}
            items={[
              {
                key: "connection",
                label: t("detail.tabConnection"),
                children: (
                  <div>
                    <LabeledField label={t("detail.address")} style={{ marginTop: 12 }}>
                      <Input
                        value={state.socksAddress}
                        status={previewError ? "error" : undefined}
                        placeholder="127.0.0.1:1080"
                        autoComplete="off"
                        spellCheck={false}
                        onChange={(event) => useStore.getState().setSocksAddress(event.target.value)}
                      />
                    </LabeledField>
                    <LabeledField label={t("detail.username")} style={{ marginTop: 12 }}>
                      <Space.Compact block>
                        <Input ref={usernameRef as never} value={node.username} readOnly spellCheck={false} style={{ fontFamily: "ui-monospace, monospace", fontSize: 12 }} />
                        <Button type="text" onClick={() => void copyText(node.username, t("label.username"), setHintState, usernameRef.current?.nativeElement)}>
                          {t("detail.copy")}
                        </Button>
                      </Space.Compact>
                    </LabeledField>
                    <LabeledField label={t("detail.password")} style={{ marginTop: 12 }}>
                      <Input
                        value={state.socksPassword}
                        autoComplete="off"
                        spellCheck={false}
                        onChange={(event) => useStore.getState().setSocksPassword(event.target.value)}
                      />
                    </LabeledField>
                    <Flex justify="space-between" align="center" gap={8} style={{ margin: "20px 0 10px" }}>
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                        {state.format === "link" ? t("detail.previewLink") : t("detail.previewCurl")}
                      </Typography.Text>
                      <Segmented
                        value={state.format}
                        options={[
                          { label: t("detail.formatLink"), value: "link" },
                          { label: "curl", value: "curl" },
                        ]}
                        onChange={(value) => useStore.getState().setFormat(value as "link" | "curl")}
                      />
                    </Flex>
                    <Input.TextArea
                      ref={previewRef as never}
                      rows={4}
                      readOnly
                      spellCheck={false}
                      value={preview}
                      style={{ fontFamily: "ui-monospace, monospace", fontSize: 12 }}
                    />
                    {previewError && (
                      <Typography.Text type="danger" role="status" style={{ display: "block", marginTop: 12, fontSize: 12, overflowWrap: "anywhere" }}>
                        {previewError}
                      </Typography.Text>
                    )}
                    {hint && (
                      <Typography.Text
                        role="status"
                        type={hint.failed ? "danger" : "secondary"}
                        style={{ display: "block", marginTop: 8, fontSize: 12 }}
                      >
                        {hint.message}
                      </Typography.Text>
                    )}
                    <Button
                      type="primary"
                      block
                      style={{ marginTop: 16 }}
                      disabled={!preview}
                      onClick={() =>
                        void copyText(preview, state.format === "link" ? t("label.socksLink") : t("label.curlCommand"), setHintState, previewRef.current?.nativeElement)
                      }
                    >
                      {state.format === "link" ? t("detail.copyLink") : t("detail.copyCurl")}
                    </Button>
                  </div>
                ),
              },
              { key: "diagnostics", label: t("detail.tabDiagnostics"), children: <Diagnostics node={node} /> },
            ]}
          />
        </>
      )}
    </Modal>
  );
}

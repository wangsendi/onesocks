import { Button, Collapse, Descriptions, Flex, Input, Modal, Segmented, Space, Tabs, Typography } from "antd";
import { useEffect, useRef, useState } from "react";
import { theme } from "antd";
import { probeNode } from "../probes";
import { useStore } from "../store";
import type { DetailPage } from "../store";
import type { IPInfo, IPReport, NodeInfo } from "../types";
import { connectionValues, copyText, countryName, dateTime, nodeName, probePending, scoreText, sourceName } from "../utils";

const verdicts: Record<string, string> = {
  clean: "未发现明显代理特征",
  suspicious: "存在可疑特征",
  vpn_likely: "较明显的代理特征",
  vpn_detected: "检测到代理 / VPN 特征",
};

const reputations: Record<string, string> = { allowlist: "白名单", greylist: "灰名单", blocklist: "黑名单" };

const flagEntries: [keyof IPReport, string][] = [
  ["is_vpn", "VPN"],
  ["is_proxy", "代理"],
  ["is_tor", "Tor"],
  ["is_relay", "中继"],
  ["is_hosting", "托管 / 机房"],
  ["is_crawler", "爬虫"],
  ["is_satellite", "卫星网络"],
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
  const fieldEntries: [string, unknown][] = [
    ["检测结论", verdicts[data?.verdict ?? ""] ? verdicts[data?.verdict ?? ""] + "（" + data?.verdict + "）" : data?.verdict],
    ["信誉状态", reputations[data?.reputation ?? ""] ? reputations[data?.reputation ?? ""] + "（" + data?.reputation + "）" : data?.reputation],
    ["置信值", data?.confidence],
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
    ["检测模式", data?.mode || "full"],
    ["请求编号", data?.request_id],
  ];
  return (
    <div>
      <Space size={8}>
        <Button disabled={latencyPending} onClick={() => void probeNode(node.id, "latency")}>
          {latencyPending ? "检测中…" : "延迟探测"}
        </Button>
        <Button type="primary" disabled={ipPending} onClick={() => void probeNode(node.id, "ip-check")}>
          {ipPending ? "检测中…" : "IP 检测"}
        </Button>
      </Space>
      <section style={{ marginTop: 28, paddingTop: 22, borderTop: line }}>
        <Flex justify="space-between" align="center" gap={8}>
          <Typography.Text strong style={{ fontSize: 15 }}>
            HTTP 延迟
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
          {latencyPending ? "检测中…" : latency?.error || (latency?.milliseconds != null ? latency.milliseconds + " ms" : "未检测")}
        </Typography.Text>
      </section>
      <section style={{ marginTop: 28, paddingTop: 22, borderTop: line }}>
        <Flex justify="space-between" align="center" gap={8}>
          <Typography.Text strong style={{ fontSize: 15 }}>
            出口 IP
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
            {ipPending ? "检测中…" : check?.error || "未检测"}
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
              <Typography.Text style={{ fontSize: 13 }}>风险评分</Typography.Text>
            </div>
            <DescriptionsBlock entries={fieldEntries} />
            <Typography.Title level={5} style={{ margin: "26px 0 0" }}>
              识别标签
            </Typography.Title>
            <DescriptionsBlock
              entries={flagEntries.map(([key, label]) => [label, data[key] == null ? null : data[key] ? "是" : "否"])}
            />
            <Typography.Title level={5} style={{ margin: "26px 0 0" }}>
              评分依据
            </Typography.Title>
            <div>
              {signals.map((signal, index) => (
                <div key={index} style={{ padding: "14px 0", borderBottom: line, fontSize: 12, overflowWrap: "anywhere" }}>
                  <Typography.Text style={{ fontWeight: 500 }}>{signal.type}</Typography.Text>
                  <Typography.Text type="secondary" style={{ display: "block", marginTop: 4 }}>
                    {(signal.matched ? "已命中" : "未命中") + " · 权重 " + (signal.weight ?? "未提供")}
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
                  label: "完整检测响应",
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
      title="节点详情"
      open={Boolean(node)}
      onCancel={() => useStore.getState().closeDetail()}
      footer={null}
      width={560}
      maskClosable={false}
      keyboard={!state.busy}
      destroyOnHidden
    >
      {node && (
        <>
          <div style={{ paddingBlock: "16px 14px", borderBottom: "1px solid " + token.colorBorderSecondary }}>
            <Typography.Title level={4} style={{ marginTop: 6, overflowWrap: "anywhere" }}>
              {nodeName(state, node)}
            </Typography.Title>
            <Space wrap size={10} style={{ marginTop: 10 }}>
              <Typography.Text type="secondary" style={{ fontSize: 11 }}>
                {node.protocol.toUpperCase()}
              </Typography.Text>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                {sourceName(state, node.subscription_id)}
              </Typography.Text>
            </Space>
          </div>
          <Tabs
            activeKey={state.detailPage}
            onChange={(key) => useStore.getState().setDetailPage(key as DetailPage)}
            items={[
              {
                key: "connection",
                label: "连接配置",
                children: (
                  <div>
                    <Field label="SOCKS5 用户名">
                      <Space.Compact block>
                        <Input ref={usernameRef as never} value={node.username} readOnly spellCheck={false} style={{ fontFamily: "ui-monospace, monospace", fontSize: 12 }} />
                        <Button
                          type="text"
                          onClick={() => void copyText(node.username, "用户名", setHintState, usernameRef.current?.nativeElement)}
                        >
                          复制
                        </Button>
                      </Space.Compact>
                    </Field>
                    <Field label="代理地址">
                      <Input
                        value={state.socksAddress}
                        status={previewError ? "error" : undefined}
                        placeholder="127.0.0.1:1080"
                        autoComplete="off"
                        spellCheck={false}
                        onChange={(event) => useStore.getState().setSocksAddress(event.target.value)}
                      />
                    </Field>
                    <Field label="代理密码">
                      <Input
                        value={state.socksPassword}
                        autoComplete="off"
                        spellCheck={false}
                        onChange={(event) => useStore.getState().setSocksPassword(event.target.value)}
                      />
                    </Field>
                    <Flex justify="space-between" align="center" gap={8} style={{ margin: "20px 0 10px" }}>
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                        {state.format === "link" ? "连接链接" : "测试命令"}
                      </Typography.Text>
                      <Segmented
                        value={state.format}
                        options={[
                          { label: "链接", value: "link" },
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
                        void copyText(preview, state.format === "link" ? "SOCKS5 链接" : "curl 命令", setHintState, previewRef.current?.nativeElement)
                      }
                    >
                      {state.format === "link" ? "复制 SOCKS5 链接" : "复制 curl 命令"}
                    </Button>
                  </div>
                ),
              },
              { key: "diagnostics", label: "检测详情", children: <Diagnostics node={node} /> },
            ]}
          />
        </>
      )}
    </Modal>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div style={{ marginTop: 12 }}>
      <Typography.Text type="secondary" style={{ display: "block", fontSize: 12, marginBottom: 8 }}>
        {label}
      </Typography.Text>
      {children}
    </div>
  );
}

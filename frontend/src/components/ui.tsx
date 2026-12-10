import { Resizable as ResizableLib } from "react-resizable";
import { Flex, Select, Tooltip, Typography, theme } from "antd";
import type { FlexProps } from "antd";
import type { CSSProperties, FC, ReactElement, ReactNode, SyntheticEvent, ThHTMLAttributes } from "react";
import { intlLocale, t } from "../i18n";
import { detourTargetOptions } from "../nodes";
import type { StoreState } from "../store";
import type { NodeInfo, ProbeKind, SubscriptionInfo } from "../types";
import { dateTime, formatBytes, ipReport, nodeLatency, nodeName, probePending, scoreText } from "../utils";

// Shared building blocks for the two pages. Everything is plain antd plus
// theme tokens so light and dark follow ConfigProvider automatically.

// Both tables scroll their body inside the viewport; the budgets below account
// for the fixed header, page padding, one toolbar row and the pinned pagination
// (nodes additionally carries the probe strip, hence the larger offset). While
// a batch bar is shown the tables give its height back, so the pagination never
// overflows the viewport.
export const NODES_TABLE_SCROLL_Y = "calc(100vh - 340px)";
export const NODES_TABLE_SCROLL_Y_BATCH = "calc(100vh - 396px)";
export const SUBSCRIPTIONS_TABLE_SCROLL_Y = "calc(100vh - 288px)";
export const SUBSCRIPTIONS_TABLE_SCROLL_Y_BATCH = "calc(100vh - 344px)";

// Horizontal scroll budget: the sum of the fixed column widths, including the
// selection checkbox column. Tables render at the container width when it fits
// and only grow (with a scrollbar) below this point, so cells truncate with
// ellipsis instead of being squeezed.

export type MetricTone = "success" | "warning" | "danger" | "secondary";

// Section wrapper: fills the viewport height under the fixed header and carries
// the accessible name used by the skip link.
export function PageShell({ label, children }: { label: string; children: ReactNode }) {
  return (
    <section aria-label={label} style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0 }}>
      {children}
    </section>
  );
}

// One toolbar row: inline controls on the left, optional right-aligned actions.
export function Toolbar({ children, actions, ...rest }: { children?: ReactNode; actions?: ReactNode } & FlexProps) {
  return (
    <Flex wrap gap={10} align="center" {...rest}>
      {children}
      {actions && <Flex align="center" gap={8} style={{ marginInlineStart: "auto" }}>{actions}</Flex>}
    </Flex>
  );
}

// The functional strip under the toolbar: small action buttons plus inline
// progress feedback while a batch runs.
export function StatStrip({ children }: { children: ReactNode }) {
  return (
    <Flex wrap gap={12} align="center" style={{ margin: "12px 0 10px" }}>
      {children}
    </Flex>
  );
}

// The batch action bar: a floating pill centered above the page bottom. It
// appears over the content instead of occupying a row — selection appearing
// must never shift the table layout.
export function SelectionBar({ count, children }: { count: number; children: ReactNode }) {
  const { token } = theme.useToken();
  return (
    <Flex
      gap={10}
      align="center"
      style={{
        position: "fixed",
        bottom: 28,
        left: "50%",
        transform: "translateX(-50%)",
        zIndex: token.zIndexPopupBase + 20,
        padding: "8px 16px",
        borderRadius: token.borderRadiusLG,
        background: token.colorBgElevated,
        border: "1px solid " + token.colorBorderSecondary,
        boxShadow: token.boxShadowSecondary,
      }}
    >
      <Typography.Text strong style={{ fontSize: 13, marginInlineEnd: 4 }}>
        {t("batch.selected", { count })}
      </Typography.Text>
      {children}
    </Flex>
  );
}

// Table header cell wrapping react-resizable for user-adjustable column
// widths; columns without a width render as a plain th.
type ResizableTitleProps = ThHTMLAttributes<HTMLTableCellElement> & {
  width?: number;
  onResize: (e: SyntheticEvent, data: { size: { width: number; height: number } }) => void;
};

// react-resizable ships react-18-era typings; pin the surface we use so the
// component stays JSX-usable under react 19.
const Resizable = ResizableLib as unknown as FC<{
  children?: ReactNode;
  width: number;
  height: number;
  handle: ReactElement;
  onResize: (e: SyntheticEvent, data: { size: { width: number; height: number } }) => void;
  draggableOpts?: { enableUserSelectHack?: boolean };
}>;

export function ResizableTitle(props: ResizableTitleProps) {
  const { onResize, width, ...rest } = props;
  if (!width) return <th {...rest} />;
  return (
    <Resizable
      width={width}
      height={0}
      handle={<span className="react-resizable-handle" onClick={(e) => e.stopPropagation()} />}
      onResize={onResize}
      draggableOpts={{ enableUserSelectHack: false }}
    >
      <th {...rest} />
    </Resizable>
  );
}

// Latency / score metric for one node, shared by the table cells and the detail
// drawer header and summary strip. Tone follows the probe verdict; `title` keeps error details
// reachable on hover without wrapping the cell. An optional label renders the
// metric as a compact "label value" pair.
export function NodeMetricCell({ state, node, kind, label }: { state: StoreState; node: NodeInfo; kind: ProbeKind; label?: string }) {
  const pending = probePending(state, node.id, kind);
  const result = kind === "latency" ? node.latency : node.ip_check;
  const latency = nodeLatency(node);
  const value = kind === "latency" ? (latency === null ? "—" : latency + " ms") : scoreText(ipReport(node));
  const text = pending ? t("probe.running") : result?.error ? t("probeStatus.failed") : !result ? t("probeStatus.untested") : value;
  const muted = pending || (!result?.error && value === "—");
  const verdict = kind === "ip-check" && !pending ? ipReport(node)?.verdict || "" : "";
  let tone: MetricTone | undefined;
  if (!pending && result?.error) tone = "danger";
  else if (muted) tone = "secondary";
  else if (verdict === "suspicious") tone = "warning";
  else if (verdict === "vpn_likely" || verdict === "vpn_detected") tone = "danger";
  else if (kind === "latency" && latency !== null) tone = latency < 200 ? "success" : latency < 500 ? "warning" : "danger";
  else if (kind === "ip-check" && !result?.error) tone = "success";
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 6, whiteSpace: "nowrap" }}>
      {label !== undefined && (
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {label}
        </Typography.Text>
      )}
      <MetricText tone={tone} title={pending ? undefined : result?.error || undefined}>
        {text}
      </MetricText>
    </span>
  );
}

// Colored verdict text for latency / score / status cells, shared by the table,
// the detail drawer and the strip cells. `title` keeps error details reachable
// on hover without wrapping the cell.
export function MetricText({ tone, title, children }: { tone?: MetricTone; title?: string; children: ReactNode }) {
  return (
    <span title={title} style={{ whiteSpace: "nowrap" }}>
      <Typography.Text type={tone}>{children}</Typography.Text>
    </span>
  );
}

// The soft protocol chip used next to node names.
export function ProtocolTag({ label }: { label: string }) {
  const { token } = theme.useToken();
  return (
    <span
      style={{
        padding: "1px 6px",
        borderRadius: token.borderRadiusSM,
        background: token.colorFillQuaternary,
        color: token.colorTextSecondary,
        fontSize: 11,
        lineHeight: 1.6,
        flexShrink: 0,
        whiteSpace: "nowrap",
      }}
    >
      {label}
    </span>
  );
}

// The searchable chained-proxy (前置) target picker shared by the detail drawer
// and the batch modal: enabled nodes except `exclude`, searched by display
// name. Clearing the select reports the empty string, i.e. "no pick yet" in the
// drawer and "cancel" in the modal.
export function DetourSelect({ state, exclude, value, onChange }: { state: StoreState; exclude: Set<string>; value: string; onChange: (value: string) => void }) {
  const options = detourTargetOptions(state, exclude).map((node) => ({ value: node.id, label: nodeName(state, node) }));
  return (
    <Select
      showSearch
      allowClear
      style={{ width: "100%" }}
      aria-label={t("chain.select")}
      placeholder={t("chain.select")}
      value={value || undefined}
      options={options}
      filterOption={(input, option) => String(option?.label ?? "").toLowerCase().includes(input.trim().toLowerCase())}
      onChange={(next) => onChange(typeof next === "string" ? next : "")}
    />
  );
}

// Bordered card surface for list tables; the table inside scrolls internally
// while the card itself clips the rounded corners.
export function ListCard({ children }: { children: ReactNode }) {
  const { token } = theme.useToken();
  return (
    <div
      style={{
        border: "1px solid " + token.colorBorderSecondary,
        borderRadius: token.borderRadiusLG,
        background: token.colorBgContainer,
        overflow: "hidden",
      }}
    >
      {children}
    </div>
  );
}

// A small secondary label above a control, shared by the filter popover and the
// detail modal fields.
export function LabeledField({ label, children, style }: { label: ReactNode; children: ReactNode; style?: CSSProperties }) {
  return (
    <div style={{ minWidth: 0, ...style }}>
      <Typography.Text type="secondary" style={{ display: "block", fontSize: 12, marginBottom: 6 }}>
        {label}
      </Typography.Text>
      {children}
    </div>
  );
}

// One-line truncating cell: everything renders on a single line and the hover
// tooltip carries the full detail.
function TruncateCell({ title, children }: { title?: ReactNode; children: ReactNode }) {
  return (
    <Tooltip title={title} placement="topLeft">
      <span style={{ display: "block", minWidth: 0, overflow: "hidden", whiteSpace: "nowrap", textOverflow: "ellipsis" }}>
        {children}
      </span>
    </Tooltip>
  );
}

// Locale-aware full date (with year) used by the expiry display.
function fullDateTime(value: Date): string {
  return value.toLocaleString(intlLocale(), { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

// Traffic + expiry for a subscription, condensed to one line: usage first,
// quota and expiry next, provider detail (uploads, downloads, update time) in
// the tooltip. Expired quotas keep their danger styling.
export function SubscriptionTrafficCell({ subscription }: { subscription: SubscriptionInfo }) {
  const traffic = subscription.traffic;
  if (!traffic) {
    return <MetricText tone="secondary">{t("traffic.none")}</MetricText>;
  }
  const used =
    traffic.upload_bytes != null && traffic.download_bytes != null ? traffic.upload_bytes + traffic.download_bytes : null;
  const total = traffic.total_bytes != null && traffic.total_bytes > 0 ? traffic.total_bytes : null;
  const remaining = used != null && total != null ? Math.max(0, total - used) : null;
  const expiry = traffic.expires_at ? new Date(traffic.expires_at) : null;
  const expired = !!expiry && expiry <= new Date();
  const expiryText = expiry
    ? (expired ? t("traffic.expired", { time: fullDateTime(expiry) }) : t("traffic.expires", { time: fullDateTime(expiry) }))
    : t("traffic.expiryMissing");
  const usage =
    remaining != null
      ? t("traffic.remaining", { size: formatBytes(remaining) })
      : used != null
        ? t("traffic.used", { size: formatBytes(used) })
        : t("traffic.usageMissing");
  const quota = total != null ? t("traffic.total", { size: formatBytes(total) }) : t("traffic.totalMissing");
  const detail = [
    t("traffic.statsUpdated", { time: dateTime(subscription.last_success_at) }),
    traffic.upload_bytes != null ? t("traffic.upload", { size: formatBytes(traffic.upload_bytes) }) : t("traffic.uploadMissing"),
    traffic.download_bytes != null ? t("traffic.download", { size: formatBytes(traffic.download_bytes) }) : t("traffic.downloadMissing"),
    used != null && remaining != null ? t("traffic.used", { size: formatBytes(used) }) : "",
    quota,
  ]
    .filter(Boolean)
    .join("\n");
  return (
    <TruncateCell title={detail}>
      <Typography.Text strong>{usage}</Typography.Text>
      <Typography.Text type={expired ? "danger" : "secondary"}>{" · " + expiryText}</Typography.Text>
      <Typography.Text type="secondary">{" · " + quota}</Typography.Text>
    </TruncateCell>
  );
}

// Sync state for a subscription, condensed to one line: the verdict first, the
// last success time next, and errors reachable through the tooltip.
export function SubscriptionSyncCell({ subscription }: { subscription: SubscriptionInfo }) {
  const status = subscription.last_error ? t("sync.failed") : subscription.last_success_at ? t("sync.ok") : t("sync.pending");
  const tone = subscription.last_error ? "warning" : "success";
  const lastSuccess = t("sync.lastSuccess", { time: dateTime(subscription.last_success_at) });
  const detail = [lastSuccess, subscription.last_error].filter(Boolean).join("\n");
  return (
    <TruncateCell title={subscription.last_error ? detail : undefined}>
      <Typography.Text type={tone}>{status}</Typography.Text>
      {subscription.last_success_at && <Typography.Text type="secondary">{" · " + lastSuccess}</Typography.Text>}
    </TruncateCell>
  );
}

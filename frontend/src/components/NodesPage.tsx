import { DownOutlined, LinkOutlined, SearchOutlined } from "@ant-design/icons";
import { Badge, Button, Dropdown, Empty, Flex, Input, InputNumber, Modal, Popover, Select, Space, Switch, Table, Tooltip, Typography } from "antd";
import type { TableProps } from "antd";
import { useState, type SyntheticEvent } from "react";
import { theme } from "antd";
import { countryOptions, detourBroken, detourChainText, exportNodes, extraFilterKeys, filterOptions, filteredNodes } from "../nodes";
import { probeFiltered, probeIds } from "../probes";
import { useStore } from "../store";
import type { NodeInfo } from "../types";
import { countryName, ipReport, nodeLatency, nodeName, nodeScore, sourceName } from "../utils";
import {
  DetourSelect,
  SelectionBar,
  LabeledField,
  ListCard,
  NodeMetricCell,
  NODES_TABLE_SCROLL_Y,
  NODES_TABLE_SCROLL_Y_BATCH,
  PageShell,
  ProtocolTag,
  ResizableTitle,
  StatStrip,
  Toolbar,
} from "./ui";
import { t } from "../i18n";

function probeStatusOptions() {
  return [
    { value: "", label: t("probeStatus.all") },
    { value: "success", label: t("probeStatus.success") },
    { value: "failed", label: t("probeStatus.failed") },
    { value: "untested", label: t("probeStatus.untested") },
  ];
}

const NODE_WIDTHS_KEY = "onesocks.nodeColumnWidths";
const DEFAULT_NODE_COLUMN_WIDTHS: Record<string, number> = {
  node: 210, protocol: 116, subscription: 140, ip: 144, region: 144, latency: 104, score: 104, actions: 88, enabled: 116,
};

export default function NodesPage() {
  const state = useStore();
  const { token } = theme.useToken();
  const filters = state.filters;
  const filtered = filteredNodes(state);
  const selected = state.nodeSelection;
  const pages = Math.max(1, Math.ceil(filtered.length / state.pageSize));
  const current = Math.min(state.nodePage, pages);
  const advanced = extraFilterKeys.filter((key) => filters[key] !== "").length;
  const anyFilter = Object.values(filters).some((value) => value !== "");
    const probeLocked = Boolean(state.batch) || Object.keys(state.probes).length > 0;
  // Resizable columns: widths persist per browser so the table is arranged
  // once. Defaults are the designed budgets; dragging updates state and
  // localStorage, and scroll.x follows the sum.
  const [columnWidths, setColumnWidths] = useState<Record<string, number>>(() => {
    try {
      return { ...DEFAULT_NODE_COLUMN_WIDTHS, ...JSON.parse(localStorage.getItem(NODE_WIDTHS_KEY) ?? "{}") };
    } catch {
      return { ...DEFAULT_NODE_COLUMN_WIDTHS };
    }
  });
  const onColumnResize = (key: string) => (_e: SyntheticEvent, { size }: { size: { width: number; height: number } }) => {
    setColumnWidths((prev) => ({ ...prev, [key]: Math.max(72, size.width) }));
  };
  // Which enable/disable batch call is in flight, so only the pressed button
  // spins while the store keeps the rows optimistically updated.
  const [pendingEnable, setPendingEnable] = useState<null | "enable" | "disable">(null);
  // The batch 前置 modal and its in-flight call, tracked the same way.
  const [pendingDetour, setPendingDetour] = useState<null | "set" | "clear">(null);
  const [detourOpen, setDetourOpen] = useState(false);
  const [detourPick, setDetourPick] = useState("");

  const applyEnabled = async (enabled: boolean) => {
    const ids = state.nodeSelection;
    if (!ids.length || pendingEnable !== null) return;
    setPendingEnable(enabled ? "enable" : "disable");
    const ok = await useStore.getState().setNodesEnabled(ids, enabled);
    setPendingEnable(null);
    // Keep the selection when the call failed so the batch can be retried.
    if (ok) useStore.getState().clearNodeSelection();
  };

  const closeDetourModal = () => {
    setDetourOpen(false);
    setDetourPick("");
  };

  const applyDetour = async (target: string) => {
    const ids = state.nodeSelection;
    if (!ids.length || pendingDetour !== null) return;
    setPendingDetour(target ? "set" : "clear");
    const ok = await useStore.getState().setNodesDetour(ids, target);
    setPendingDetour(null);
    // Keep the selection when the call failed so the batch can be retried.
    if (ok) {
      useStore.getState().clearNodeSelection();
      closeDetourModal();
    }
  };

  const oneLine = { minWidth: 0, whiteSpace: "nowrap" as const };
  const byName = (a: NodeInfo, b: NodeInfo) => a.name.localeCompare(b.name, "zh-CN", { numeric: true }) || a.id.localeCompare(b.id);
  const columns: TableProps<NodeInfo>["columns"] = [
    {
      title: t("col.node"),
      key: "node",
      width: columnWidths.node ?? 240,
      sorter: byName,
      sortOrder: filters.sort === "name" ? "ascend" : null,
      ellipsis: true,
      render: (_, node) => (
        <Typography.Text strong type={node.enabled ? undefined : "secondary"} ellipsis={{ tooltip: nodeName(state, node) }} style={oneLine}>
          {nodeName(state, node)}
        </Typography.Text>
      ),
    },
    {
      title: t("col.protocol"),
      key: "protocol",
      width: columnWidths.protocol ?? 120,
      render: (_, node) => {
        const broken = detourBroken(state, node);
        const tip = broken ? t("chain.unavailableShort") : t("chain.tooltip", { chain: detourChainText(state, node) });
        return (
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6, whiteSpace: "nowrap" }}>
            <ProtocolTag label={node.protocol.toUpperCase()} />
            {node.detour && (
              <Tooltip title={tip}>
                <LinkOutlined aria-label={tip} style={{ color: broken ? token.colorWarning : token.colorTextSecondary, fontSize: 12 }} />
              </Tooltip>
            )}
          </span>
        );
      },
    },
    {
      title: t("col.subscription"),
      key: "subscription",
      width: columnWidths.subscription ?? 170,
      ellipsis: true,
      render: (_, node) => (
        <Typography.Text type="secondary" ellipsis={{ tooltip: sourceName(state, node.subscription_id) }} style={oneLine}>
          {sourceName(state, node.subscription_id)}
        </Typography.Text>
      ),
    },
    {
      title: t("col.ip"),
      key: "ip",
      width: columnWidths.ip ?? 150,
      ellipsis: true,
      render: (_, node) => (
        <Typography.Text code style={{ fontSize: 13 }}>
          {ipReport(node)?.ip_info?.ip || "—"}
        </Typography.Text>
      ),
    },
    {
      title: t("col.region"),
      key: "region",
      width: columnWidths.region ?? 170,
      ellipsis: true,
      render: (_, node) => {
        const info = ipReport(node)?.ip_info;
        const location = info ? [countryName(info), info.city].filter(Boolean).join(" · ") : "";
        return (
          <Typography.Text type="secondary" ellipsis={{ tooltip: location }} style={oneLine}>
            {location || "—"}
          </Typography.Text>
        );
      },
    },
    {
      title: t("col.latency"),
      key: "latency",
      width: columnWidths.latency ?? 110,
      align: "right",
      ellipsis: true,
      sorter: (a, b) => (nodeLatency(a) ?? Infinity) - (nodeLatency(b) ?? Infinity),
      sortOrder: filters.sort === "latency-asc" ? "ascend" : filters.sort === "latency-desc" ? "descend" : null,
      render: (_, node) => <NodeMetricCell state={state} node={node} kind="latency" />,
    },
    {
      title: t("col.score"),
      key: "score",
      width: columnWidths.score ?? 110,
      align: "right",
      ellipsis: true,
      sorter: (a, b) => (nodeScore(a) ?? Infinity) - (nodeScore(b) ?? Infinity),
      sortOrder: filters.sort === "score-asc" ? "ascend" : filters.sort === "score-desc" ? "descend" : null,
      render: (_, node) => <NodeMetricCell state={state} node={node} kind="ip-check" />,
    },
    {
      title: t("col.enabled"),
      key: "enabled",
      width: columnWidths.enabled ?? 116,
      align: "center",
      render: (_, node) => (
        <Tooltip title={t("node.enableTooltip")}>
          <Switch
            size="small"
            checked={node.enabled}
            loading={Boolean(state.enabling[node.id])}
            disabled={state.busy && !state.enabling[node.id]}
            aria-label={t("col.enabled") + " · " + nodeName(state, node)}
            onChange={(checked) => void useStore.getState().setNodesEnabled([node.id], checked)}
          />
        </Tooltip>
      ),
    },
    {
      title: t("col.actions"),
      key: "actions",
      width: columnWidths.actions ?? 90,
      align: "right",
      // The detail drawer is maskless, so opening it here keeps the table
      // clickable and a click on another row just swaps the drawer content.
      render: (_, node) => (
        <Button size="small" onClick={() => useStore.getState().openDetail(node.id)}>
          {t("action.details")}
        </Button>
      ),
    },
  ];
  const resizableColumns = columns.map((column) => ({
    ...column,
    onHeaderCell: () => ({
      width: columnWidths[String(column.key)] ?? DEFAULT_NODE_COLUMN_WIDTHS[String(column.key)] ?? 120,
      onResize: onColumnResize(String(column.key)),
    }),
  })) as TableProps<NodeInfo>["columns"];

  return (
    <PageShell label={t("nav.nodes")}>
      <Toolbar>
        <Input
          allowClear
          prefix={<SearchOutlined style={{ color: token.colorTextQuaternary }} />}
          placeholder={t("search.placeholder")}
          aria-label={t("search.placeholder")}
          value={filters.search}
          onChange={(event) => useStore.getState().setFilter("search", event.target.value)}
          style={{ flex: "1 0 220px", minWidth: 220 }}
        />
        <Select
          style={{ width: 150 }}
          aria-label={t("filter.subscription")}
          value={filters.subscription}
          options={filterOptions(state.subscriptions.map((sub) => [sub.id, sub.name]), filters.subscription, t("filter.allSubscriptions"))}
          onChange={(value) => useStore.getState().setFilter("subscription", value)}
        />
        <Select
          style={{ width: 130 }}
          aria-label={t("filter.protocol")}
          value={filters.protocol}
          options={filterOptions([...new Set(state.nodes.map((node) => node.protocol))].sort().map((p) => [p, p] as [string, string]), filters.protocol, t("filter.allProtocols"))}
          onChange={(value) => useStore.getState().setFilter("protocol", value)}
        />
        <Select
          style={{ width: 150 }}
          aria-label={t("filter.country")}
          value={filters.country}
          options={countryOptions(state, filters.country)}
          onChange={(value) => useStore.getState().setFilter("country", value)}
        />
        <Popover
          trigger={["click"]}
          open={state.filtersOpen}
          onOpenChange={(open) => useStore.getState().toggleFilters(open)}
          title={t("filter.more")}
          content={
            <Flex wrap gap={12} style={{ width: 320 }}>
              <LabeledField label={t("filter.latencyStatus")} style={{ flex: "1 1 200px" }}>
                <Select style={{ width: "100%" }} aria-label={t("filter.latencyStatus")} value={filters.latencyStatus} options={probeStatusOptions()} onChange={(value) => useStore.getState().setFilter("latencyStatus", value)} />
              </LabeledField>
              <LabeledField label={t("filter.ipStatus")} style={{ flex: "1 1 200px" }}>
                <Select style={{ width: "100%" }} aria-label={t("filter.ipStatus")} value={filters.ipStatus} options={probeStatusOptions()} onChange={(value) => useStore.getState().setFilter("ipStatus", value)} />
              </LabeledField>
              <LabeledField label={t("filter.latencyMax")} style={{ flex: "1 1 200px" }}>
                <InputNumber style={{ width: "100%" }} min={0} step={1} placeholder={t("filter.unlimited")} aria-label={t("filter.latencyMax")} value={filters.latencyMax === "" ? null : Number(filters.latencyMax)} onChange={(value) => useStore.getState().setFilter("latencyMax", value == null ? "" : String(value))} />
              </LabeledField>
              <LabeledField label={t("filter.scoreMax")} style={{ flex: "1 1 200px" }}>
                <InputNumber style={{ width: "100%" }} min={0} max={1} step={0.01} placeholder={t("filter.unlimited")} aria-label={t("filter.scoreMax")} value={filters.scoreMax === "" ? null : Number(filters.scoreMax)} onChange={(value) => useStore.getState().setFilter("scoreMax", value == null ? "" : String(value))} />
              </LabeledField>
            </Flex>
          }
        >
          <Button aria-expanded={state.filtersOpen}>
            {t("filter.more")}
            {advanced > 0 && <Badge count={advanced} color={token.colorPrimary} style={{ marginInlineStart: 8 }} />}
          </Button>
        </Popover>
        <Button type="text" disabled={!anyFilter} onClick={() => useStore.getState().resetFilters()}>
          {t("action.reset")}
        </Button>
        <Dropdown
          trigger={["click"]}
          disabled={filtered.length === 0}
          menu={{
            items: [
              { key: "csv", label: t("export.csv") },
              { key: "txt", label: t("export.socks") },
              { key: "json", label: t("export.json") },
            ],
            onClick: ({ key }) => void exportNodes(key as "csv" | "txt" | "json"),
          }}
        >
          <Button disabled={filtered.length === 0}>
            {t("export.button", { count: filtered.length })}
            <DownOutlined />
          </Button>
        </Dropdown>
      </Toolbar>

      {selected.length > 0 && (
        <SelectionBar count={selected.length}>
          <Button size="small" loading={pendingEnable === "enable"} disabled={pendingEnable !== null || state.busy} onClick={() => void applyEnabled(true)}>
            {t("batch.enable")}
          </Button>
          <Button size="small" loading={pendingEnable === "disable"} disabled={pendingEnable !== null || state.busy} onClick={() => void applyEnabled(false)}>
            {t("batch.disable")}
          </Button>
          <Button size="small" disabled={pendingEnable !== null || pendingDetour !== null || state.busy} onClick={() => setDetourOpen(true)}>
            {t("chain.set")}
          </Button>
          <Button
            size="small"
            loading={pendingDetour === "clear"}
            disabled={pendingEnable !== null || pendingDetour !== null || state.busy}
            onClick={() => void applyDetour("")}
          >
            {t("chain.clear")}
          </Button>
          <Button size="small" disabled={probeLocked || state.busy} onClick={() => void probeIds("latency", selected)}>
            {t("probe.selectedLatency", { count: selected.length })}
          </Button>
          <Button size="small" disabled={probeLocked || state.busy} onClick={() => void probeIds("ip-check", selected)}>
            {t("probe.selectedIP", { count: selected.length })}
          </Button>
          <Button size="small" type="text" disabled={pendingEnable !== null} onClick={() => useStore.getState().clearNodeSelection()}>
            {t("batch.clear")}
          </Button>
        </SelectionBar>
      )}

      <StatStrip>
        <Space wrap size={8}>
          <Button size="small" disabled={probeLocked || filtered.length === 0} onClick={() => void probeFiltered("latency")}>
            {state.batch?.kind === "latency" ? t("probe.running") : t("probe.batchLatency")}
          </Button>
          <Button size="small" disabled={probeLocked || filtered.length === 0} onClick={() => void probeFiltered("ip-check")}>
            {state.batch?.kind === "ip-check" ? t("probe.running") : t("probe.batchIP")}
          </Button>
          {state.batch && (
            <Button size="small" type="text" onClick={() => useStore.getState().stopProbes()}>
              {t("probe.stop")}
            </Button>
          )}
        </Space>
        {state.probeProgress && (
          <Typography.Text type="success" style={{ fontSize: 12 }}>{state.probeProgress}</Typography.Text>
        )}
      </StatStrip>

      {/* Batch 前置 modal: one searchable target applied to the whole selection;
          cycle and disabled-target rejections surface through the notice system. */}
      <Modal
        title={t("chain.select")}
        open={detourOpen}
        width={440}
        onCancel={closeDetourModal}
        destroyOnHidden
        footer={
          <Flex justify="end" gap={8}>
            <Button onClick={closeDetourModal}>{t("action.cancel")}</Button>
            <Button type="primary" loading={pendingDetour === "set"} disabled={!detourPick || pendingDetour !== null} onClick={() => void applyDetour(detourPick)}>
              {t("chain.set")}
            </Button>
          </Flex>
        }
      >
        <DetourSelect state={state} exclude={new Set(selected)} value={detourPick} onChange={setDetourPick} />
      </Modal>

      <ListCard>
        <Table<NodeInfo>
          size="middle"
          rowKey="id"
          tableLayout="fixed"
          components={{ header: { cell: ResizableTitle } }}
          onChange={(_pagination, _filters, sorter) => {
            const active = Array.isArray(sorter) ? sorter[0] : sorter;
            const key = String(active.field && (active.field as { key?: string }).key || "");
            const order = active.order === "ascend" ? "asc" : active.order === "descend" ? "desc" : "";
            const next = order && (key === "latency" || key === "score") ? `${key}-${order}` : key === "node" && order === "asc" ? "name" : "";
            if (next !== useStore.getState().filters.sort) useStore.getState().setFilter("sort", next);
          }}
          scroll={{ x: (resizableColumns ?? []).reduce((sum, c) => sum + (typeof c.width === "number" ? c.width : 0), 32), y: selected.length ? NODES_TABLE_SCROLL_Y_BATCH : NODES_TABLE_SCROLL_Y }}
          rowSelection={{
            // Selection lives in the store and is keyed by node id, so it
            // survives pagination, filters and page switches; rows that leave
            // the table (deleted subscription, refreshed feed) are pruned by
            // the store on the next sync.
            selectedRowKeys: selected,
            preserveSelectedRowKeys: true,
            onChange: (keys) => useStore.getState().setNodeSelection(keys.map(String)),
          }}
          columns={resizableColumns}
          dataSource={filtered}
          loading={state.loading}
          locale={{
            emptyText:
              state.nodes.length === 0 ? (
                <Empty description={t("empty.noNodes")}>
                  <Button type="primary" onClick={() => useStore.getState().openSubscriptionForm()}>
                    {t("empty.addFirstSubscription")}
                  </Button>
                </Empty>
              ) : (
                <Empty description={t("empty.noMatchingNodes")} image={Empty.PRESENTED_IMAGE_SIMPLE} />
              ),
          }}
          pagination={{
            current,
            pageSize: state.pageSize,
            total: filtered.length,
            showSizeChanger: true,
            pageSizeOptions: [10, 20, 50, 100],
            showQuickJumper: pages > 5,
            onChange: (page, size) => {
              const store = useStore.getState();
              if (size !== state.pageSize) store.setPageSize(size);
              else store.setNodePage(page);
            },
          }}
        />
      </ListCard>
    </PageShell>
  );
}

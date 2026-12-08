import { DownOutlined, SearchOutlined } from "@ant-design/icons";
import { Badge, Button, Dropdown, Empty, Flex, Input, InputNumber, Popover, Select, Space, Switch, Table, Tooltip, Typography } from "antd";
import type { TableProps } from "antd";
import { useState } from "react";
import { theme } from "antd";
import { countryOptions, exportNodes, extraFilterKeys, filterOptions, filteredNodes, sortOptions } from "../nodes";
import { probeFiltered, probeIds } from "../probes";
import { useStore } from "../store";
import type { NodeInfo } from "../types";
import { countryName, ipReport, nodeName, probeState, sourceName } from "../utils";
import {
  BatchBar,
  LabeledField,
  ListCard,
  NodeMetricCell,
  NODES_TABLE_SCROLL_X,
  NODES_TABLE_SCROLL_Y,
  NODES_TABLE_SCROLL_Y_BATCH,
  PageShell,
  ProtocolTag,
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

export default function NodesPage() {
  const state = useStore();
  const { token } = theme.useToken();
  const filters = state.filters;
  const filtered = filteredNodes(state);
  const selected = state.nodeSelection;
  const pages = Math.max(1, Math.ceil(filtered.length / state.pageSize));
  const current = Math.min(state.nodePage, pages);
  const missing = filtered.filter((node) => probeState(node.ip_check) !== "success").length;
  const advanced = extraFilterKeys.filter((key) => filters[key] !== "").length;
  const anyFilter = Object.values(filters).some((value) => value !== "");
  const probeLocked = Boolean(state.batch) || Object.keys(state.probes).length > 0;
  // Which enable/disable batch call is in flight, so only the pressed button
  // spins while the store keeps the rows optimistically updated.
  const [pendingEnable, setPendingEnable] = useState<null | "enable" | "disable">(null);

  const applyEnabled = async (enabled: boolean) => {
    const ids = state.nodeSelection;
    if (!ids.length || pendingEnable !== null) return;
    setPendingEnable(enabled ? "enable" : "disable");
    const ok = await useStore.getState().setNodesEnabled(ids, enabled);
    setPendingEnable(null);
    // Keep the selection when the call failed so the batch can be retried.
    if (ok) useStore.getState().clearNodeSelection();
  };

  const oneLine = { minWidth: 0, whiteSpace: "nowrap" as const };
  const columns: TableProps<NodeInfo>["columns"] = [
    {
      title: t("col.node"),
      key: "node",
      width: 220,
      ellipsis: true,
      render: (_, node) => (
        <Typography.Text strong type={node.enabled ? undefined : "secondary"} ellipsis={{ tooltip: nodeName(state, node) }} style={oneLine}>
          {nodeName(state, node)}
        </Typography.Text>
      ),
    },
    { title: t("col.protocol"), key: "protocol", width: 90, render: (_, node) => <ProtocolTag label={node.protocol.toUpperCase()} /> },
    {
      title: t("col.subscription"),
      key: "subscription",
      width: 160,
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
      width: 136,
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
      width: 160,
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
    { title: t("col.latency"), key: "latency", width: 104, align: "right", ellipsis: true, render: (_, node) => <NodeMetricCell state={state} node={node} kind="latency" /> },
    { title: t("col.score"), key: "score", width: 100, align: "right", ellipsis: true, render: (_, node) => <NodeMetricCell state={state} node={node} kind="ip-check" /> },
    {
      title: t("col.enabled"),
      key: "enabled",
      width: 84,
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
      width: 90,
      align: "right",
      // Connect and Details opened the same dialog on different tabs; one
      // entry point is enough, the tabs live inside.
      render: (_, node) => (
        <Button size="small" onClick={() => useStore.getState().openDetail(node.id, "connection")}>
          {t("action.details")}
        </Button>
      ),
    },
  ];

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
        <Select
          style={{ width: 140 }}
          aria-label={t("sort.aria")}
          value={filters.sort}
          options={sortOptions()}
          onChange={(value) => useStore.getState().setFilter("sort", value)}
        />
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
        <Button disabled={state.busy} onClick={() => useStore.getState().openImportForm()}>
          {t("import.button")}
        </Button>
      </Toolbar>

      <StatStrip>
        <Space wrap size={8}>
          <Button size="small" disabled={probeLocked || filtered.length === 0} onClick={() => void probeFiltered("latency")}>
            {state.batch?.kind === "latency" && !state.batch.incompleteOnly ? t("probe.running") : t("probe.batchLatency")}
          </Button>
          <Button size="small" disabled={probeLocked || filtered.length === 0} onClick={() => void probeFiltered("ip-check")}>
            {state.batch?.kind === "ip-check" && !state.batch.incompleteOnly ? t("probe.running") : t("probe.batchIP")}
          </Button>
          <Tooltip title={t("probe.retestTooltip")}>
            <Button size="small" disabled={probeLocked || missing === 0} onClick={() => void probeFiltered("ip-check", true)}>
              {state.batch?.incompleteOnly ? t("probe.retestRunning") : t("probe.retest", { count: missing })}
            </Button>
          </Tooltip>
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

      {selected.length > 0 && (
        <BatchBar count={selected.length}>
          <Button size="small" loading={pendingEnable === "enable"} disabled={pendingEnable !== null || state.busy} onClick={() => void applyEnabled(true)}>
            {t("batch.enable")}
          </Button>
          <Button size="small" loading={pendingEnable === "disable"} disabled={pendingEnable !== null || state.busy} onClick={() => void applyEnabled(false)}>
            {t("batch.disable")}
          </Button>
          <Button size="small" disabled={probeLocked || state.busy} onClick={() => void probeIds("latency", selected)}>
            {state.batch?.kind === "latency" && !state.batch.incompleteOnly ? t("probe.running") : t("probe.batchLatency")}
          </Button>
          <Button size="small" disabled={probeLocked || state.busy} onClick={() => void probeIds("ip-check", selected)}>
            {state.batch?.kind === "ip-check" && !state.batch.incompleteOnly ? t("probe.running") : t("probe.batchIP")}
          </Button>
          <Button size="small" type="text" disabled={pendingEnable !== null} onClick={() => useStore.getState().clearNodeSelection()}>
            {t("batch.clear")}
          </Button>
          {state.batch && (
            <Button size="small" type="text" onClick={() => useStore.getState().stopProbes()}>
              {t("probe.stop")}
            </Button>
          )}
          {state.probeProgress && (
            <Typography.Text type="success" style={{ fontSize: 12 }}>{state.probeProgress}</Typography.Text>
          )}
        </BatchBar>
      )}

      <ListCard>
        <Table<NodeInfo>
          size="middle"
          rowKey="id"
          tableLayout="fixed"
          scroll={{ x: NODES_TABLE_SCROLL_X, y: selected.length ? NODES_TABLE_SCROLL_Y_BATCH : NODES_TABLE_SCROLL_Y }}
          rowSelection={{
            // Selection lives in the store and is keyed by node id, so it
            // survives pagination, filters and page switches; rows that leave
            // the table (deleted subscription, refreshed feed) are pruned by
            // the store on the next sync.
            selectedRowKeys: selected,
            preserveSelectedRowKeys: true,
            onChange: (keys) => useStore.getState().setNodeSelection(keys.map(String)),
          }}
          columns={columns}
          dataSource={filtered}
          loading={state.loading}
          locale={{
            emptyText:
              state.nodes.length === 0 ? (
                <Empty description={t("empty.noNodes")}>
                  <Space>
                    <Button type="primary" onClick={() => useStore.getState().openSubscriptionForm()}>
                      {t("empty.addFirstSubscription")}
                    </Button>
                    <Button onClick={() => useStore.getState().openImportForm()}>
                      {t("import.button")}
                    </Button>
                  </Space>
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

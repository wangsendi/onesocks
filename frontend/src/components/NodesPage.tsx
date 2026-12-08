import { DownOutlined, SearchOutlined } from "@ant-design/icons";
import { Badge, Button, Dropdown, Empty, Flex, Input, InputNumber, Popover, Select, Space, Table, Tooltip, Typography } from "antd";
import type { TableProps } from "antd";
import { theme } from "antd";
import { countryOptions, exportNodes, extraFilterKeys, filterOptions, filteredNodes, sortOptions } from "../nodes";
import { probeFiltered } from "../probes";
import { useStore } from "../store";
import type { StoreState } from "../store";
import type { NodeInfo, ProbeKind } from "../types";
import { countryName, ipReport, nodeLatency, nodeName, probePending, probeState, scoreText, sourceName } from "../utils";
import { LabeledField, ListCard, MetricText, NODES_TABLE_SCROLL_X, NODES_TABLE_SCROLL_Y, PageShell, ProtocolTag, StatStrip, Toolbar } from "./ui";
import { t } from "../i18n";

function metricCell(state: StoreState, node: NodeInfo, kind: ProbeKind) {
  const pending = probePending(state, node.id, kind);
  const result = kind === "latency" ? node.latency : node.ip_check;
  const latency = nodeLatency(node);
  const value = kind === "latency" ? (latency === null ? "—" : latency + " ms") : scoreText(ipReport(node));
  const text = pending ? t("probe.running") : result?.error ? t("probeStatus.failed") : !result ? t("probeStatus.untested") : value;
  const muted = pending || (!result?.error && value === "—");
  const verdict = kind === "ip-check" && !pending ? ipReport(node)?.verdict || "" : "";
  let tone: "danger" | "warning" | "secondary" | "success" | undefined;
  if (!pending && result?.error) tone = "danger";
  else if (muted) tone = "secondary";
  else if (verdict === "suspicious") tone = "warning";
  else if (verdict === "vpn_likely" || verdict === "vpn_detected") tone = "danger";
  else if (kind === "latency" && latency !== null) tone = latency < 200 ? "success" : latency < 500 ? "warning" : "danger";
  else if (kind === "ip-check" && !result?.error) tone = "success";
  return <MetricText tone={tone} title={pending ? undefined : result?.error || undefined}>{text}</MetricText>;
}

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
  const pages = Math.max(1, Math.ceil(filtered.length / state.pageSize));
  const current = Math.min(state.nodePage, pages);
  const missing = filtered.filter((node) => probeState(node.ip_check) !== "success").length;
  const advanced = extraFilterKeys.filter((key) => filters[key] !== "").length;
  const anyFilter = Object.values(filters).some((value) => value !== "");
  const probeLocked = Boolean(state.batch) || Object.keys(state.probes).length > 0;

  const columns: TableProps<NodeInfo>["columns"] = [
    {
      title: t("col.node"),
      key: "node",
      width: 420,
      ellipsis: true,
      render: (_, node) => (
        <Flex align="center" gap={8} style={{ minWidth: 0, whiteSpace: "nowrap" }}>
          <Typography.Text strong ellipsis={{ tooltip: nodeName(state, node) }} style={{ flex: "0 1 auto", minWidth: 0 }}>
            {nodeName(state, node)}
          </Typography.Text>
          <ProtocolTag label={node.protocol.toUpperCase()} />
          <Typography.Text
            type="secondary"
            ellipsis={{ tooltip: sourceName(state, node.subscription_id) }}
            style={{ fontSize: 12, flex: "0 1 auto", minWidth: 0, maxWidth: 180 }}
          >
            {sourceName(state, node.subscription_id)}
          </Typography.Text>
        </Flex>
      ),
    },
    {
      title: t("col.exit"),
      key: "exit",
      width: 280,
      ellipsis: true,
      render: (_, node) => {
        const info = ipReport(node)?.ip_info;
        const location = info ? [countryName(info), info.city].filter(Boolean).join(" · ") : "";
        return (
          <Flex align="center" gap={8} style={{ minWidth: 0, whiteSpace: "nowrap" }}>
            <Typography.Text code style={{ fontSize: 13, flexShrink: 0 }}>
              {info?.ip || "—"}
            </Typography.Text>
            <Typography.Text
              type="secondary"
              ellipsis={{ tooltip: location }}
              style={{ fontSize: 12, flex: "0 1 auto", minWidth: 0 }}
            >
              {location}
            </Typography.Text>
          </Flex>
        );
      },
    },
    { title: t("col.latency"), key: "latency", width: 120, align: "right", ellipsis: true, render: (_, node) => metricCell(state, node, "latency") },
    { title: t("col.score"), key: "score", width: 120, align: "right", ellipsis: true, render: (_, node) => metricCell(state, node, "ip-check") },
    {
      title: t("col.actions"),
      key: "actions",
      width: 160,
      align: "right",
      render: (_, node) => (
        <Space size={4}>
          <Button size="small" onClick={() => useStore.getState().openDetail(node.id, "connection")}>
            {t("action.connect")}
          </Button>
          <Button size="small" type="text" onClick={() => useStore.getState().openDetail(node.id, "diagnostics")}>
            {t("action.details")}
          </Button>
        </Space>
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

      <ListCard>
        <Table<NodeInfo>
          size="middle"
          rowKey="id"
          tableLayout="fixed"
          scroll={{ x: NODES_TABLE_SCROLL_X, y: NODES_TABLE_SCROLL_Y }}
          columns={columns}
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

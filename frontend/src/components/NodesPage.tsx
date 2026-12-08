import { DownOutlined, SearchOutlined } from "@ant-design/icons";
import { Button, Dropdown, Empty, Flex, Input, InputNumber, Select, Space, Table, Tooltip, Typography } from "antd";
import type { TableProps } from "antd";
import { theme } from "antd";
import { countryOptions, exportNodes, extraFilterKeys, filterOptions, filteredNodes, sortOptions } from "../nodes";
import { probeFiltered } from "../probes";
import { useStore } from "../store";
import type { StoreState } from "../store";
import type { NodeInfo, ProbeKind } from "../types";
import { countryName, ipReport, nodeLatency, nodeName, probePending, probeState, scoreText, sourceName } from "../utils";

function metricCell(state: StoreState, node: NodeInfo, kind: ProbeKind) {
  const pending = probePending(state, node.id, kind);
  const result = kind === "latency" ? node.latency : node.ip_check;
  const latency = nodeLatency(node);
  const value = kind === "latency" ? (latency === null ? "—" : latency + " ms") : scoreText(ipReport(node));
  const text = pending ? "检测中…" : result?.error ? "失败" : !result ? "未检测" : value;
  const muted = pending || (!result?.error && value === "—");
  const verdict = kind === "ip-check" && !pending ? ipReport(node)?.verdict || "" : "";
  let tone: "danger" | "warning" | "secondary" | "success" | undefined;
  if (!pending && result?.error) tone = "danger";
  else if (muted) tone = "secondary";
  else if (verdict === "suspicious") tone = "warning";
  else if (verdict === "vpn_likely" || verdict === "vpn_detected") tone = "danger";
  else if (kind === "latency" && latency !== null) tone = latency < 200 ? "success" : latency < 500 ? "warning" : "danger";
  else if (kind === "ip-check" && !result?.error) tone = "success";
  return (
    <span title={pending ? undefined : result?.error || undefined}>
      <Typography.Text type={tone}>{text}</Typography.Text>
    </span>
  );
}

const probeStatusOptions = [
  { value: "", label: "全部状态" },
  { value: "success", label: "成功" },
  { value: "failed", label: "失败" },
  { value: "untested", label: "未检测" },
];

export default function NodesPage() {
  const state = useStore();
  const { token } = theme.useToken();
  const filters = state.filters;
  const filtered = filteredNodes(state);
  const pages = Math.max(1, Math.ceil(filtered.length / state.pageSize));
  const current = Math.min(state.nodePage, pages);
  const missing = filtered.filter((node) => probeState(node.ip_check) !== "success").length;
  const activeFilters = extraFilterKeys.filter((key) => filters[key] !== "").length;
  const anyFilter = Object.values(filters).some((value) => value !== "");
  const probeLocked = Boolean(state.batch) || Object.keys(state.probes).length > 0;
  const line = "1px solid " + token.colorBorderSecondary;

  const columns: TableProps<NodeInfo>["columns"] = [
    {
      title: "节点",
      key: "node",
      render: (_, node) => (
        <Space size={8} wrap>
          <Typography.Text strong ellipsis style={{ maxWidth: 260 }}>
            {nodeName(state, node)}
          </Typography.Text>
          <TagSoft label={node.protocol.toUpperCase()} />
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {sourceName(state, node.subscription_id)}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: "出口 IP / 地区",
      key: "exit",
      render: (_, node) => {
        const info = ipReport(node)?.ip_info;
        const location = info ? [countryName(info), info.city].filter(Boolean).join(" · ") : "";
        return (
          <Space size={8} wrap>
            <Typography.Text code style={{ fontSize: 13 }}>
              {info?.ip || "—"}
            </Typography.Text>
            {location && (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                {location}
              </Typography.Text>
            )}
          </Space>
        );
      },
    },
    { title: "延迟", key: "latency", align: "right", render: (_, node) => metricCell(state, node, "latency") },
    { title: "风险评分", key: "score", align: "right", render: (_, node) => metricCell(state, node, "ip-check") },
    {
      title: "操作",
      key: "actions",
      align: "right",
      render: (_, node) => (
        <Space size={4} wrap>
          <Button size="small" onClick={() => useStore.getState().openDetail(node.id, "connection")}>
            连接
          </Button>
          <Button size="small" type="text" onClick={() => useStore.getState().openDetail(node.id, "diagnostics")}>
            详情
          </Button>
        </Space>
      ),
    },
  ];

  return (
    <section aria-label="节点池">
      <Flex wrap gap={10} align="center">
        <Input
          allowClear
          prefix={<SearchOutlined style={{ color: token.colorTextQuaternary }} />}
          placeholder="搜索节点、IP 或地区"
          aria-label="搜索节点、IP 或地区"
          value={filters.search}
          onChange={(event) => useStore.getState().setFilter("search", event.target.value)}
          style={{ flex: "1 0 200px", minWidth: 200 }}
        />
        <Select
          style={{ width: 160 }}
          aria-label="按订阅筛选"
          value={filters.subscription}
          options={filterOptions(state.subscriptions.map((sub) => [sub.id, sub.name]), filters.subscription, "全部订阅")}
          onChange={(value) => useStore.getState().setFilter("subscription", value)}
        />
        <Button aria-expanded={state.filtersOpen} onClick={() => useStore.getState().toggleFilters()}>
          筛选{activeFilters ? ` · ${activeFilters}` : ""}
        </Button>
        <Dropdown
          trigger={["click"]}
          disabled={filtered.length === 0}
          menu={{
            items: [
              { key: "csv", label: "CSV 表格" },
              { key: "txt", label: "SOCKS5 链接" },
              { key: "json", label: "完整 JSON" },
            ],
            onClick: ({ key }) => void exportNodes(key as "csv" | "txt" | "json"),
          }}
        >
          <Button disabled={filtered.length === 0}>
            导出（{filtered.length}）
            <DownOutlined />
          </Button>
        </Dropdown>
      </Flex>

      {state.filtersOpen && (
        <Flex wrap gap={12} style={{ marginTop: 16, paddingBlock: 16, borderTop: line, borderBottom: line }}>
          <FilterField label="协议">
            <Select
              style={{ width: "100%" }}
              aria-label="协议"
              value={filters.protocol}
              options={filterOptions([...new Set(state.nodes.map((node) => node.protocol))].sort().map((p) => [p, p] as [string, string]), filters.protocol, "全部协议")}
              onChange={(value) => useStore.getState().setFilter("protocol", value)}
            />
          </FilterField>
          <FilterField label="国家/地区">
            <Select
              style={{ width: "100%" }}
              aria-label="国家/地区"
              value={filters.country}
              options={countryOptions(state, filters.country)}
              onChange={(value) => useStore.getState().setFilter("country", value)}
            />
          </FilterField>
          <FilterField label="延迟检测">
            <Select
              style={{ width: "100%" }}
              aria-label="延迟检测"
              value={filters.latencyStatus}
              options={probeStatusOptions}
              onChange={(value) => useStore.getState().setFilter("latencyStatus", value)}
            />
          </FilterField>
          <FilterField label="IP 检测">
            <Select
              style={{ width: "100%" }}
              aria-label="IP 检测"
              value={filters.ipStatus}
              options={probeStatusOptions}
              onChange={(value) => useStore.getState().setFilter("ipStatus", value)}
            />
          </FilterField>
          <FilterField label="延迟上限（ms）">
            <InputNumber
              style={{ width: "100%" }}
              min={0}
              step={1}
              placeholder="不限"
              aria-label="延迟上限（ms）"
              value={filters.latencyMax === "" ? null : Number(filters.latencyMax)}
              onChange={(value) => useStore.getState().setFilter("latencyMax", value == null ? "" : String(value))}
            />
          </FilterField>
          <FilterField label="评分上限">
            <InputNumber
              style={{ width: "100%" }}
              min={0}
              max={1}
              step={0.01}
              placeholder="不限"
              aria-label="评分上限"
              value={filters.scoreMax === "" ? null : Number(filters.scoreMax)}
              onChange={(value) => useStore.getState().setFilter("scoreMax", value == null ? "" : String(value))}
            />
          </FilterField>
        </Flex>
      )}

      <Flex wrap justify="space-between" align="center" gap={12} style={{ marginTop: 16 }}>
        <Space wrap size={8}>
          <Button disabled={probeLocked || filtered.length === 0} onClick={() => void probeFiltered("latency")}>
            {state.batch?.kind === "latency" && !state.batch.incompleteOnly ? "检测中…" : "批量延迟探测"}
          </Button>
          <Button disabled={probeLocked || filtered.length === 0} onClick={() => void probeFiltered("ip-check")}>
            {state.batch?.kind === "ip-check" && !state.batch.incompleteOnly ? "检测中…" : "批量 IP 检测"}
          </Button>
          <Tooltip title="只检测当前筛选范围内未检测或上次失败的节点，包含其他分页">
            <Button disabled={probeLocked || missing === 0} onClick={() => void probeFiltered("ip-check", true)}>
              {state.batch?.incompleteOnly ? "补测中…" : `补测 IP（${missing}）`}
            </Button>
          </Tooltip>
          {state.batch && (
            <Button type="text" onClick={() => useStore.getState().stopProbes()}>
              停止检测
            </Button>
          )}
        </Space>
        <Space size={8}>
          <Button type="text" disabled={!anyFilter} onClick={() => useStore.getState().resetFilters()}>
            重置
          </Button>
          <Select
            style={{ width: 150 }}
            aria-label="节点排序"
            value={filters.sort}
            options={sortOptions}
            onChange={(value) => useStore.getState().setFilter("sort", value)}
          />
        </Space>
      </Flex>

      <Flex wrap gap={16} align="center" style={{ margin: "14px 0 10px" }}>
        <Typography.Text strong>
          {filtered.length === state.nodes.length
            ? `共 ${filtered.length} 个节点`
            : `${filtered.length} / ${state.nodes.length} 个节点`}
        </Typography.Text>
        {state.probeProgress && (
          <Typography.Text type="success">{state.probeProgress}</Typography.Text>
        )}
        <Typography.Text type="secondary" style={{ marginInlineStart: "auto" }}>
          {state.lastSync}
        </Typography.Text>
      </Flex>

      <Table<NodeInfo>
        size="middle"
        rowKey="id"
        columns={columns}
        dataSource={filtered}
        loading={state.loading}
        locale={{
          emptyText:
            state.nodes.length === 0 ? (
              <Empty description="还没有节点">
                <Button type="primary" onClick={() => useStore.getState().openSubscriptionForm()}>
                  添加第一个订阅
                </Button>
              </Empty>
            ) : (
              <Empty description="没有匹配的节点" image={Empty.PRESENTED_IMAGE_SIMPLE} />
            ),
        }}
        pagination={{
          current,
          pageSize: state.pageSize,
          total: filtered.length,
          showSizeChanger: true,
          pageSizeOptions: [10, 20, 50, 100],
          showQuickJumper: pages > 5,
          showTotal: (total, range) => `显示 ${range[0]}–${range[1]}，共 ${total} 个`,
          onChange: (page, size) => {
            const store = useStore.getState();
            if (size !== state.pageSize) store.setPageSize(size);
            else store.setNodePage(page);
          },
        }}
      />
    </section>
  );
}

function TagSoft({ label }: { label: string }) {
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
      }}
    >
      {label}
    </span>
  );
}

function FilterField({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div style={{ flex: "1 1 200px", minWidth: 0 }}>
      <Typography.Text type="secondary" style={{ display: "block", fontSize: 12, marginBottom: 6 }}>
        {label}
      </Typography.Text>
      {children}
    </div>
  );
}

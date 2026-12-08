import { Button, Empty, Flex, Space, Table, Typography } from "antd";
import type { TableProps } from "antd";
import { useStore } from "../store";
import type { SubscriptionInfo } from "../types";
import { dateTime, formatBytes } from "../utils";

function trafficCell(subscription: SubscriptionInfo) {
  const traffic = subscription.traffic;
  if (!traffic) {
    return <Typography.Text type="secondary">流量未提供</Typography.Text>;
  }
  const used =
    traffic.upload_bytes != null && traffic.download_bytes != null ? traffic.upload_bytes + traffic.download_bytes : null;
  const total = traffic.total_bytes != null && traffic.total_bytes > 0 ? traffic.total_bytes : null;
  const remaining = used != null && total != null ? Math.max(0, total - used) : null;
  const expiry = traffic.expires_at ? new Date(traffic.expires_at) : null;
  const expired = !!expiry && expiry <= new Date();
  const expiryText = expiry
    ? (expired ? "已到期 · " : "到期 ") +
      expiry.toLocaleString("zh-CN", { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" })
    : "到期时间未提供";
  const detail = [
    used != null && remaining != null ? "已用 " + formatBytes(used) : "",
    total != null ? "总计 " + formatBytes(total) : "总额未提供",
  ]
    .filter(Boolean)
    .join(" / ");
  return (
    <div
      title={[
        "服务商统计，更新于 " + dateTime(subscription.last_success_at),
        traffic.upload_bytes != null ? "上传 " + formatBytes(traffic.upload_bytes) : "上传量未提供",
        traffic.download_bytes != null ? "下载 " + formatBytes(traffic.download_bytes) : "下载量未提供",
      ].join("\n")}
    >
      <Typography.Text strong>
        {remaining != null ? "剩余 " + formatBytes(remaining) : used != null ? "已用 " + formatBytes(used) : "用量未提供"}
      </Typography.Text>
      <Typography.Text type="secondary" style={{ display: "block", fontSize: 11, marginTop: 4 }}>
        {detail}
      </Typography.Text>
      <Typography.Text type={expired ? "danger" : "secondary"} style={{ display: "block", fontSize: 11, marginTop: 4 }}>
        {expiryText}
      </Typography.Text>
    </div>
  );
}

function syncCell(subscription: SubscriptionInfo) {
  return (
    <div>
      <Typography.Text type={subscription.last_error ? "warning" : "success"} style={{ fontSize: 11 }}>
        {subscription.last_error ? "更新失败" : subscription.last_success_at ? "已同步" : "尚未同步"}
      </Typography.Text>
      <Typography.Text type="secondary" style={{ display: "block", fontSize: 11, marginTop: 4 }}>
        最近成功 {dateTime(subscription.last_success_at)}
      </Typography.Text>
      {subscription.last_error && (
        <Typography.Text type="danger" style={{ display: "block", fontSize: 11, marginTop: 4, overflowWrap: "anywhere" }}>
          {subscription.last_error}
        </Typography.Text>
      )}
    </div>
  );
}

export default function SubscriptionsPage() {
  const state = useStore();
  const columns: TableProps<SubscriptionInfo>["columns"] = [
    {
      title: "订阅",
      key: "name",
      render: (_, subscription) => (
        <div>
          <Typography.Text strong>{subscription.name}</Typography.Text>
          <div
            title={subscription.url}
            style={{ fontFamily: "ui-monospace, monospace", fontSize: 11, marginTop: 4, overflowWrap: "anywhere", whiteSpace: "normal" }}
          >
            {subscription.url}
          </div>
          <Typography.Text type="secondary" style={{ display: "block", fontSize: 11, marginTop: 4 }}>
            每 {subscription.refresh_interval} 自动更新
          </Typography.Text>
        </div>
      ),
    },
    { title: "节点", key: "count", render: (_, subscription) => subscription.node_count },
    { title: "流量 / 到期", key: "traffic", render: (_, subscription) => trafficCell(subscription) },
    { title: "同步状态", key: "sync", render: (_, subscription) => syncCell(subscription) },
    {
      title: "操作",
      key: "actions",
      align: "right",
      render: (_, subscription) => (
        <Space size={4} wrap>
          <Button
            type="text"
            size="small"
            disabled={state.busy}
            loading={state.pendingRefresh === subscription.id}
            onClick={() => useStore.getState().refreshSubscription(subscription)}
          >
            刷新
          </Button>
          <Button type="text" size="small" disabled={state.busy} onClick={() => useStore.getState().openSubscriptionForm(subscription)}>
            编辑
          </Button>
          <Button type="text" size="small" danger disabled={state.busy} onClick={() => useStore.getState().openDeleteForm(subscription)}>
            删除
          </Button>
        </Space>
      ),
    },
  ];
  return (
    <section className="subscription-panel" aria-label="订阅管理">
      <Flex justify="space-between" align="center" gap={20} style={{ padding: "3px 0 22px" }}>
        <Typography.Title level={4} style={{ margin: 0 }}>
          订阅来源
        </Typography.Title>
        <Typography.Text type="secondary" style={{ fontSize: 11 }}>
          共 {state.subscriptions.length} 个订阅
        </Typography.Text>
      </Flex>
      <Table<SubscriptionInfo>
        rowKey="id"
        columns={columns}
        dataSource={state.subscriptions}
        loading={state.loading}
        pagination={false}
        locale={{
          emptyText: (
            <Empty description="还没有订阅">
              <Button type="primary" onClick={() => useStore.getState().openSubscriptionForm()}>
                添加订阅
              </Button>
            </Empty>
          ),
        }}
      />
    </section>
  );
}

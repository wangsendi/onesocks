import { Button, Empty, Space, Table, Typography } from "antd";
import type { TableProps } from "antd";
import { useState } from "react";
import { t } from "../i18n";
import { useStore } from "../store";
import type { SubscriptionInfo } from "../types";
import { ListCard, PageShell, SUBSCRIPTIONS_TABLE_SCROLL_X, SUBSCRIPTIONS_TABLE_SCROLL_Y, SubscriptionSyncCell, SubscriptionTrafficCell, Toolbar } from "./ui";

// The subscriptions table keeps its pager in component state: the store's
// nodePage belongs to the nodes table and the store semantics stay untouched.
export default function SubscriptionsPage() {
  const state = useStore();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const pages = Math.max(1, Math.ceil(state.subscriptions.length / pageSize));
  const current = Math.min(page, pages);

  const columns: TableProps<SubscriptionInfo>["columns"] = [
    {
      title: t("sub.col.name"),
      key: "name",
      width: 150,
      ellipsis: true,
      render: (_, subscription) => (
        <Typography.Text strong ellipsis={{ tooltip: subscription.name }} style={{ maxWidth: "100%" }}>
          {subscription.name}
        </Typography.Text>
      ),
    },
    {
      title: t("sub.col.url"),
      key: "url",
      width: 290,
      ellipsis: true,
      render: (_, subscription) => (
        <Typography.Text code ellipsis={{ tooltip: subscription.url }} style={{ maxWidth: "100%", fontSize: 12 }}>
          {subscription.url}
        </Typography.Text>
      ),
    },
    { title: t("sub.col.count"), key: "count", width: 60, align: "right", ellipsis: true, render: (_, subscription) => subscription.node_count },
    {
      title: t("sub.col.traffic"),
      key: "traffic",
      width: 330,
      ellipsis: true,
      render: (_, subscription) => <SubscriptionTrafficCell subscription={subscription} />,
    },
    {
      title: t("sub.col.sync"),
      key: "sync",
      width: 220,
      ellipsis: true,
      render: (_, subscription) => <SubscriptionSyncCell subscription={subscription} />,
    },
    {
      title: t("col.actions"),
      key: "actions",
      width: 180,
      align: "right",
      render: (_, subscription) => (
        <Space size={4}>
          <Button
            type="text"
            size="small"
            disabled={state.busy}
            loading={state.pendingRefresh === subscription.id}
            aria-label={`${t("sub.refresh")} ${subscription.name}`}
            onClick={() => useStore.getState().refreshSubscription(subscription)}
          >
            {t("sub.refresh")}
          </Button>
          <Button type="text" size="small" disabled={state.busy} onClick={() => useStore.getState().openSubscriptionForm(subscription)}>
            {t("sub.edit")}
          </Button>
          <Button type="text" size="small" danger disabled={state.busy} onClick={() => useStore.getState().openDeleteForm(subscription)}>
            {t("sub.delete")}
          </Button>
        </Space>
      ),
    },
  ];

  return (
    <PageShell label={t("nav.subscriptions")}>
      <Toolbar
        actions={
          <>
            <Button disabled={state.busy} onClick={() => useStore.getState().openWarpForm()}>
              {t("sub.addWarp")}
            </Button>
            <Button type="primary" disabled={state.busy} onClick={() => useStore.getState().openSubscriptionForm()}>
              {t("sub.add")}
            </Button>
          </>
        }
      />
      <ListCard>
        <Table<SubscriptionInfo>
          size="middle"
          rowKey="id"
          tableLayout="fixed"
          scroll={{ x: SUBSCRIPTIONS_TABLE_SCROLL_X, y: SUBSCRIPTIONS_TABLE_SCROLL_Y }}
          columns={columns}
          dataSource={state.subscriptions}
          loading={state.loading}
          locale={{
            emptyText: (
              <Empty description={t("empty.noSubscriptions")}>
                <Button type="primary" onClick={() => useStore.getState().openSubscriptionForm()}>
                  {t("sub.add")}
                </Button>
              </Empty>
            ),
          }}
          pagination={{
            current,
            pageSize,
            total: state.subscriptions.length,
            showSizeChanger: true,
            pageSizeOptions: [10, 20, 50, 100],
            showQuickJumper: pages > 5,
            onChange: (next, size) => {
              if (size !== pageSize) {
                setPageSize(size);
                setPage(1);
              } else setPage(next);
            },
          }}
        />
      </ListCard>
    </PageShell>
  );
}

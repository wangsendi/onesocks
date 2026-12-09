import { Button, Empty, Modal, Space, Table, Typography } from "antd";
import type { TableProps } from "antd";
import { useState, type SyntheticEvent } from "react";
import { t } from "../i18n";
import { useStore } from "../store";
import type { SubscriptionInfo } from "../types";
import { isManualImport } from "../utils";
import {
  SelectionBar,
  ListCard,
  PageShell,
  SUBSCRIPTIONS_TABLE_SCROLL_Y,
  SUBSCRIPTIONS_TABLE_SCROLL_Y_BATCH,
  SubscriptionSyncCell,
  ResizableTitle,
  SubscriptionTrafficCell,
  Toolbar,
} from "./ui";

// Names shown verbatim in the batch delete confirmation; the rest collapse into
// an "and N more" line.
const CONFIRM_NAME_LIMIT = 5;

// The subscriptions table keeps its pager in component state: the store's
// nodePage belongs to the nodes table and the store semantics stay untouched.
const DEFAULT_SUB_COLUMN_WIDTHS: Record<string, number> = {
  name: 140, url: 260, count: 64, traffic: 300, sync: 200, actions: 180,
};

export default function SubscriptionsPage() {
  const state = useStore();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const selected = state.subSelection;
  // Which batch action is in flight, so only the pressed button spins.
  const [refreshing, setRefreshing] = useState(false);
  const [confirmIDs, setConfirmIDs] = useState<string[] | null>(null);
  const pages = Math.max(1, Math.ceil(state.subscriptions.length / pageSize));
  const current = Math.min(page, pages);

  const refreshSelected = async () => {
    if (refreshing || !selected.length) return;
    setRefreshing(true);
    await useStore.getState().refreshSubscriptions(selected);
    setRefreshing(false);
  };

  const confirmDelete = async () => {
    if (!confirmIDs) return;
    const ok = await useStore.getState().deleteSubscriptions(confirmIDs);
    // On failure the modal stays open (the notice carries the error) so the
    // batch can be retried.
    if (ok) {
      setConfirmIDs(null);
      useStore.getState().clearSubSelection();
    }
  };

  const confirmSubs = (confirmIDs ?? [])
    .map((id) => state.subscriptions.find((sub) => sub.id === id))
    .filter((sub): sub is SubscriptionInfo => Boolean(sub));
  const confirmShown = confirmSubs.slice(0, CONFIRM_NAME_LIMIT);
  const confirmRest = Math.max(0, confirmSubs.length - confirmShown.length);

  const SUB_WIDTHS_KEY = "onesocks.subColumnWidths";
  const [columnWidths, setColumnWidths] = useState<Record<string, number>>(() => {
    try {
      return { ...DEFAULT_SUB_COLUMN_WIDTHS, ...JSON.parse(localStorage.getItem(SUB_WIDTHS_KEY) ?? "{}") };
    } catch {
      return { ...DEFAULT_SUB_COLUMN_WIDTHS };
    }
  });
  const onColumnResize = (key: string) => (_e: SyntheticEvent, { size }: { size: { width: number; height: number } }) => {
    setColumnWidths((prev) => ({ ...prev, [key]: Math.max(72, size.width) }));
  };
  const columns: TableProps<SubscriptionInfo>["columns"] = [
    {
      title: t("sub.col.name"),
      key: "name",
      width: columnWidths.name ?? 140,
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
      width: columnWidths.url ?? 260,
      ellipsis: true,
      render: (_, subscription) => {
        // Manual imports carry a "manual:<id>" pseudo URL that means nothing to
        // the user; the localized label replaces it, tooltip included.
        if (isManualImport(subscription.url)) {
          return (
            <Typography.Text type="secondary" ellipsis={{ tooltip: t("sub.manualImport") }} style={{ maxWidth: "100%" }}>
              {t("sub.manualImport")}
            </Typography.Text>
          );
        }
        return (
          <Typography.Text code ellipsis={{ tooltip: subscription.url }} style={{ maxWidth: "100%", fontSize: 12 }}>
            {subscription.url}
          </Typography.Text>
        );
      },
    },
    { title: t("sub.col.count"), key: "count", width: 64, align: "right", ellipsis: true, sorter: (a, b) => a.node_count - b.node_count, render: (_, subscription) => subscription.node_count },
    {
      title: t("sub.col.traffic"),
      key: "traffic",
      width: columnWidths.traffic ?? 300,
      ellipsis: true,
      render: (_, subscription) => <SubscriptionTrafficCell subscription={subscription} />,
    },
    {
      title: t("sub.col.sync"),
      key: "sync",
      width: columnWidths.sync ?? 200,
      ellipsis: true,
      render: (_, subscription) => <SubscriptionSyncCell subscription={subscription} />,
    },
    {
      title: t("col.actions"),
      key: "actions",
      width: columnWidths.actions ?? 180,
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
  const resizableColumns = columns.map((column) => ({
    ...column,
    onHeaderCell: () => ({
      width: columnWidths[String(column.key)] ?? DEFAULT_SUB_COLUMN_WIDTHS[String(column.key)] ?? 120,
      onResize: onColumnResize(String(column.key)),
    }),
  })) as TableProps<SubscriptionInfo>["columns"];

  return (
    <PageShell label={t("nav.subscriptions")}>
      <Toolbar
        actions={
          <>
            <Button disabled={state.busy} onClick={() => useStore.getState().openWarpForm()}>
              {t("sub.addWarp")}
            </Button>
            <Button disabled={state.busy} onClick={() => useStore.getState().openImportForm()}>
              {t("import.button")}
            </Button>
            <Button type="primary" disabled={state.busy} onClick={() => useStore.getState().openSubscriptionForm()}>
              {t("sub.add")}
            </Button>
          </>
        }
      />
      {selected.length > 0 && (
        <SelectionBar count={selected.length}>
          <Button size="small" loading={refreshing} disabled={refreshing || state.busy} onClick={() => void refreshSelected()}>
            {t("batch.refreshSelected")}
          </Button>
          <Button size="small" danger disabled={state.busy} onClick={() => setConfirmIDs(selected)}>
            {t("batch.deleteSelected")}
          </Button>
          <Button size="small" type="text" disabled={state.busy} onClick={() => useStore.getState().clearSubSelection()}>
            {t("batch.clear")}
          </Button>
        </SelectionBar>
      )}
      <ListCard>
        <Table<SubscriptionInfo>
          size="middle"
          rowKey="id"
          tableLayout="fixed"
          components={{ header: { cell: ResizableTitle } }}
          scroll={{ x: Object.values(columnWidths).reduce((sum, w) => sum + w, 0), y: selected.length ? SUBSCRIPTIONS_TABLE_SCROLL_Y_BATCH : SUBSCRIPTIONS_TABLE_SCROLL_Y }}
          rowSelection={{
            // Selection lives in the store and is keyed by subscription id, so
            // it survives pagination and page switches; rows that disappear
            // (already deleted, pruned feed) are dropped by the store on the
            // next sync.
            selectedRowKeys: selected,
            preserveSelectedRowKeys: true,
            onChange: (keys) => useStore.getState().setSubSelection(keys.map(String)),
          }}
          columns={resizableColumns}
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
      <Modal
        title={t("batch.deleteTitle")}
        open={confirmIDs !== null}
        centered
        width={480}
        onCancel={() => setConfirmIDs(null)}
        maskClosable={false}
        keyboard={!state.busy}
        destroyOnHidden
        okText={t("batch.deleteSelected")}
        cancelText={t("action.cancel")}
        okButtonProps={{ danger: true }}
        confirmLoading={state.busy}
        onOk={() => void confirmDelete()}
      >
        <Typography.Text style={{ display: "block", marginTop: 24 }}>
          {t("batch.deleteConfirm", { count: confirmIDs?.length ?? 0 })}
        </Typography.Text>
        <div style={{ marginTop: 12 }}>
          {confirmShown.map((subscription) => (
            <Typography.Text key={subscription.id} style={{ display: "block", fontSize: 12, overflowWrap: "anywhere" }}>
              {subscription.name}
            </Typography.Text>
          ))}
          {confirmRest > 0 && (
            <Typography.Text type="secondary" style={{ display: "block", fontSize: 12 }}>
              {t("batch.moreCount", { count: confirmRest })}
            </Typography.Text>
          )}
        </div>
      </Modal>
    </PageShell>
  );
}

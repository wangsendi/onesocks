import { MoonFilled, ReloadOutlined, SunFilled } from "@ant-design/icons";
import { Badge, Button, Flex, Layout, Segmented, Tooltip, Typography } from "antd";
import { useEffect } from "react";
import NodesPage from "./NodesPage";
import SubscriptionsPage from "./SubscriptionsPage";
import { useStore } from "../store";
import type { PageName } from "../store";
import { duration } from "../utils";

// Single top-bar layout: brand + page switch on the left, service state in
// the middle, utilities on the right. The page body is a centered column
// with one slim action row per page.
export default function Shell() {
  const page = useStore((state) => state.page);
  const nodesCount = useStore((state) => state.nodes.length);
  const subsCount = useStore((state) => state.subscriptions.length);
  const status = useStore((state) => state.status);
  const disconnected = useStore((state) => state.disconnected);
  const generation = useStore((state) => state.generation);
  const loading = useStore((state) => state.loading);
  const busy = useStore((state) => state.busy);
  const hasAPIToken = useStore((state) => Boolean(state.config?.api_token));
  const mode = useStore((state) => state.theme);

  useEffect(() => {
    let timer: number | undefined;
    const schedule = () => {
      timer = window.setTimeout(tick, 15000);
    };
    const tick = async () => {
      await useStore.getState().pollTick();
      schedule();
    };
    schedule();
    return () => window.clearTimeout(timer);
  }, []);

  const dot = disconnected ? "error" : status?.updating ? "processing" : status?.ready ? "success" : "default";
  const stateText = disconnected ? "连接中断" : status?.updating ? "订阅更新中" : status?.ready ? "服务运行中" : "正在准备";
  const updateHint = !disconnected && status && status.generation !== generation ? "节点已更新" : "";

  return (
    <Layout style={{ minHeight: "100vh" }}>
      <Layout.Header>
        <Flex align="center" gap={20} style={{ maxWidth: 1280, marginInline: "auto", height: "100%" }}>
          <Typography.Title level={4} style={{ margin: 0, lineHeight: 1 }}>
            onesocks
          </Typography.Title>
          <Segmented
            value={page}
            onChange={(value) => useStore.getState().switchPage(value as PageName)}
            options={[
              { value: "nodes", label: `节点池 ${nodesCount}` },
              { value: "subscriptions", label: `订阅管理 ${subsCount}` },
            ]}
          />
          <Badge status={dot} text={<Typography.Text type="secondary" style={{ fontSize: 12 }}>{stateText}</Typography.Text>} />
          {status && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {duration(status.uptime_seconds)}
            </Typography.Text>
          )}
          <Flex align="center" gap={8} style={{ marginInlineStart: "auto" }}>
            {updateHint && (
              <Typography.Text type="warning" style={{ fontSize: 12 }}>
                节点已更新
              </Typography.Text>
            )}
            <Typography.Text type="secondary" style={{ fontSize: 11, fontFamily: "ui-monospace, monospace" }}>
              {status?.version ? "v" + status.version.replace(/^v/, "") : "onesocks"}
            </Typography.Text>
            <Tooltip title="刷新列表">
              <Button
                type="text"
                aria-label="刷新列表"
                icon={<ReloadOutlined />}
                loading={loading}
                disabled={loading || busy}
                onClick={() => void useStore.getState().reload()}
              />
            </Tooltip>
            <Button
              type="text"
              aria-label="切换深色模式"
              icon={mode === "dark" ? <SunFilled /> : <MoonFilled />}
              onClick={() => useStore.getState().toggleTheme()}
            />
            {hasAPIToken && (
              <Button type="text" size="small" onClick={() => useStore.getState().showLogin()}>
                退出
              </Button>
            )}
          </Flex>
        </Flex>
      </Layout.Header>
      <Layout.Content id="main-content" style={{ maxWidth: 1280, width: "100%", marginInline: "auto", height: "calc(100vh - 56px)", overflow: "hidden", padding: "20px 24px 16px", outline: "none" }}>
        {page === "nodes" ? <NodesPage /> : <SubscriptionsPage />}
      </Layout.Content>
    </Layout>
  );
}

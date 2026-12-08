import { AppstoreOutlined, LinkOutlined, MoonFilled, ReloadOutlined, SunFilled } from "@ant-design/icons";
import { Alert, Badge, Button, Layout, Menu, Space, Switch, Typography } from "antd";
import { useEffect } from "react";
import NodesPage from "./NodesPage";
import SubscriptionsPage from "./SubscriptionsPage";
import { useStore } from "../store";
import type { PageName } from "../store";
import { duration } from "../utils";

const { Sider, Content } = Layout;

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
  const version = status?.version ? "v" + status.version.replace(/^v/, "") : "onesocks";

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
  const runtime = status ? "已运行 " + duration(status.uptime_seconds) : "";
  const updateHint = !disconnected && status && status.generation !== generation ? "节点已更新" : "";

  return (
    <Layout style={{ minHeight: "100vh" }}>
      <Sider width={208} theme={mode} breakpoint="lg" collapsedWidth={64}>
        <div style={{ display: "flex", flexDirection: "column", height: "100%", padding: "28px 8px 24px" }}>
          <div style={{ padding: "0 8px" }}>
            <span className="wordmark">onesocks</span>
          </div>
          <Menu
            theme={mode}
            mode="inline"
            selectedKeys={[page]}
            style={{ border: 0, marginTop: 40, background: "transparent" }}
            onClick={({ key }) => useStore.getState().switchPage(key as PageName)}
            items={[
              {
                key: "nodes",
                icon: <AppstoreOutlined />,
                label: (
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                    节点池
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      {nodesCount}
                    </Typography.Text>
                  </span>
                ),
              },
              {
                key: "subscriptions",
                icon: <LinkOutlined />,
                label: (
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                    订阅管理
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      {subsCount}
                    </Typography.Text>
                  </span>
                ),
              },
            ]}
          />
          <div style={{ marginTop: "auto", padding: "0 12px", display: "grid", gap: 8 }}>
            <Typography.Text type="secondary" style={{ fontSize: 11, fontFamily: "ui-monospace, monospace" }}>
              {version}
            </Typography.Text>
            <Space size={8}>
              <Switch
                size="small"
                checked={mode === "dark"}
                checkedChildren={<MoonFilled />}
                unCheckedChildren={<SunFilled />}
                onChange={() => useStore.getState().toggleTheme()}
                aria-label="切换深色模式"
              />
              <Typography.Text type="secondary" style={{ fontSize: 11 }}>
                深色模式
              </Typography.Text>
            </Space>
          </div>
        </div>
      </Sider>
      <Layout>
        <Content id="main-content" style={{ maxWidth: 1660, width: "100%", marginInline: "auto", padding: "32px 32px 40px", outline: "none" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 24, marginBottom: 26 }}>
            <div>
              <Typography.Title level={3} style={{ margin: 0 }}>
                {page === "nodes" ? "节点池" : "订阅管理"}
              </Typography.Title>
              <Space wrap size={[14, 8]} style={{ marginTop: 9, fontSize: 12 }}>
                <Badge status={dot} text={<Typography.Text type="secondary" style={{ fontSize: 12 }}>{stateText}</Typography.Text>} />
                {runtime && (
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    {runtime}
                  </Typography.Text>
                )}
                {hasAPIToken && (
                  <Button type="text" size="small" onClick={() => useStore.getState().showLogin()}>
                    退出登录
                  </Button>
                )}
              </Space>
            </div>
            <Space wrap size={10}>
              <Button
                icon={<ReloadOutlined />}
                loading={loading}
                disabled={loading || busy}
                onClick={() => void useStore.getState().reload()}
              >
                刷新列表
              </Button>
              <Button disabled={busy} onClick={() => useStore.getState().openWarpForm()}>
                ＋ 注册 WARP
              </Button>
              <Button type="primary" disabled={busy} onClick={() => useStore.getState().openSubscriptionForm()}>
                ＋ 添加订阅
              </Button>
            </Space>
          </div>
          {updateHint && (
            <Alert type="info" showIcon={false} message={updateHint} style={{ marginBottom: 18 }} />
          )}
          {page === "nodes" ? <NodesPage /> : <SubscriptionsPage />}
        </Content>
      </Layout>
    </Layout>
  );
}

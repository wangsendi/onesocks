import { MoonFilled, ReloadOutlined, SunFilled } from "@ant-design/icons";
import { Badge, Button, Flex, Layout, Segmented, Tooltip, Typography } from "antd";
import { useEffect } from "react";
import { t } from "../i18n";
import type { Lang } from "../i18n";
import { useStore } from "../store";
import type { PageName } from "../store";
import { formatUptime } from "../utils";
import NodesPage from "./NodesPage";
import SubscriptionsPage from "./SubscriptionsPage";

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
  const lang = useStore((state) => state.lang);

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
  const stateText = disconnected
    ? t("state.disconnected")
    : status?.updating
      ? t("state.updating")
      : status?.ready
        ? t("state.ready")
        : t("state.preparing");
  const updateHint = !disconnected && status && status.generation !== generation ? t("state.nodesUpdated") : "";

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
              { value: "nodes", label: `${t("nav.nodes")} ${nodesCount}` },
              { value: "subscriptions", label: `${t("nav.subscriptions")} ${subsCount}` },
            ]}
          />
          <Badge status={dot} text={<Typography.Text type="secondary" style={{ fontSize: 12 }}>{stateText}</Typography.Text>} />
          {status && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {formatUptime(status.uptime_seconds)}
            </Typography.Text>
          )}
          <Flex align="center" gap={8} style={{ marginInlineStart: "auto" }}>
            {updateHint && (
              <Typography.Text type="warning" style={{ fontSize: 12 }}>
                {updateHint}
              </Typography.Text>
            )}
            <Typography.Text type="secondary" style={{ fontSize: 11, fontFamily: "ui-monospace, monospace" }}>
              {status?.version ? "v" + status.version.replace(/^v/, "") : "onesocks"}
            </Typography.Text>
            <Tooltip title={t("action.refreshList")}>
              <Button
                type="text"
                aria-label={t("action.refreshList")}
                icon={<ReloadOutlined />}
                loading={loading}
                disabled={loading || busy}
                onClick={() => void useStore.getState().reload()}
              />
            </Tooltip>
            <Tooltip title={t("action.switchLang")}>
              <Segmented
                value={lang}
                onChange={(value) => useStore.getState().setLanguage(value as Lang)}
                options={[
                  { value: "zh", label: "中" },
                  { value: "en", label: "EN" },
                ]}
              />
            </Tooltip>
            <Button
              type="text"
              aria-label={t("action.toggleTheme")}
              icon={mode === "dark" ? <SunFilled /> : <MoonFilled />}
              onClick={() => useStore.getState().toggleTheme()}
            />
            {hasAPIToken && (
              <Button type="text" size="small" onClick={() => useStore.getState().showLogin()}>
                {t("action.logout")}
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

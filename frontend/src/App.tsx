import { theme } from "antd";
import { useEffect } from "react";
import BootPanel from "./components/BootPanel";
import NodeDetailDrawer from "./components/NodeDetailDrawer";
import DeleteModal from "./components/DeleteModal";
import ImportModal from "./components/ImportModal";
import LoginPanel from "./components/LoginPanel";
import NoticeHost from "./components/NoticeHost";
import Shell from "./components/Shell";
import SubscriptionModal from "./components/SubscriptionModal";
import WarpModal from "./components/WarpModal";
import { t } from "./i18n";
import { useStore } from "./store";

export default function Root() {
  const view = useStore((state) => state.view);
  const mode = useStore((state) => state.theme);
  // Subscribed so a language switch re-renders the skip link copy.
  useStore((state) => state.lang);
  const start = useStore((state) => state.start);
  const { token } = theme.useToken();

  useEffect(() => {
    void start();
  }, [start]);

  useEffect(() => {
    document.documentElement.style.background = token.colorBgBase;
    document.documentElement.style.colorScheme = mode;
  }, [token.colorBgBase, mode]);

  return (
    <>
      <a className="skip-link" href="#main-content">
        {t("a11y.skip")}
      </a>
      <NoticeHost />
      {view === "boot" ? <BootPanel /> : view === "login" ? <LoginPanel /> : <Shell />}
      <SubscriptionModal />
      <DeleteModal />
      <WarpModal />
      <ImportModal />
      <NodeDetailDrawer />
    </>
  );
}

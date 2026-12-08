import { theme } from "antd";
import { useEffect } from "react";
import BootPanel from "./components/BootPanel";
import ConnectionModal from "./components/ConnectionModal";
import DeleteModal from "./components/DeleteModal";
import LoginPanel from "./components/LoginPanel";
import NoticeHost from "./components/NoticeHost";
import Shell from "./components/Shell";
import SubscriptionModal from "./components/SubscriptionModal";
import WarpModal from "./components/WarpModal";
import { useStore } from "./store";

export default function Root() {
  const view = useStore((state) => state.view);
  const mode = useStore((state) => state.theme);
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
        跳到主要内容
      </a>
      <NoticeHost />
      {view === "boot" ? <BootPanel /> : view === "login" ? <LoginPanel /> : <Shell />}
      <SubscriptionModal />
      <DeleteModal />
      <WarpModal />
      <ConnectionModal />
    </>
  );
}

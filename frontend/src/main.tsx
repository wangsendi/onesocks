import { App as AntApp, ConfigProvider, theme } from "antd";
import zhCN from "antd/locale/zh_CN";
import { createRoot } from "react-dom/client";
import Root from "./App";
import { useStore } from "./store";
import "./app.css";

function Themed() {
  const mode = useStore((state) => state.theme);
  return (
    <ConfigProvider locale={zhCN} theme={{ algorithm: mode === "dark" ? theme.darkAlgorithm : theme.defaultAlgorithm }}>
      <AntApp>
        <Root />
      </AntApp>
    </ConfigProvider>
  );
}

createRoot(document.getElementById("root")!).render(<Themed />);

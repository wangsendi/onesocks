import { App as AntApp, ConfigProvider, theme } from "antd";
import zhCN from "antd/locale/zh_CN";
import { createRoot } from "react-dom/client";
import Root from "./App";
import { useStore } from "./store";
import "./app.css";

// The palette follows the original onesocks page: a calm paper background with
// a warm green accent instead of the framework default blue.
const accent = "#537a48";

function Themed() {
  const mode = useStore((state) => state.theme);
  const dark = mode === "dark";
  return (
    <ConfigProvider
      locale={zhCN}
      theme={{
        algorithm: dark ? theme.darkAlgorithm : theme.defaultAlgorithm,
        token: {
          colorPrimary: accent,
          colorLink: accent,
          borderRadius: 10,
          fontSize: 14,
          fontFamily: `-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", "WenQuanYi Micro Hei", sans-serif`,
          colorBgLayout: dark ? "#151714" : "#fafbf8",
          colorError: "#b44545",
        },
        components: {
          Layout: { headerBg: dark ? "#1d201c" : "#ffffff", headerHeight: 56, headerPadding: "0 24px" },
          Menu: { itemSelectedBg: dark ? "#26302a" : "#edf3e8", itemSelectedColor: accent },
          Table: { headerBg: dark ? "#1d201c" : "#f3f4f0", cellPaddingBlock: 12, cellFontSize: 13 },
          Button: { controlHeight: 36, paddingContentHorizontal: 16 },
        },
      }}
    >
      <AntApp>
        <Root />
      </AntApp>
    </ConfigProvider>
  );
}

createRoot(document.getElementById("root")!).render(<Themed />);

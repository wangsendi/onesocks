import { App as AntApp, ConfigProvider, theme } from "antd";
import enUS from "antd/locale/en_US";
import zhCN from "antd/locale/zh_CN";
import { createRoot } from "react-dom/client";
import Root from "./App";
import { useStore } from "./store";
import "react-resizable/css/styles.css";
import "./app.css";

// The palette follows the original onesocks page: a calm paper background with
// a warm green accent instead of the framework default blue.
const accent = "#537a48";

function Themed() {
  const mode = useStore((state) => state.theme);
  const lang = useStore((state) => state.lang);
  return (
    <ConfigProvider
      locale={lang === "en" ? enUS : zhCN}
      theme={{
        algorithm: mode === "dark" ? theme.darkAlgorithm : theme.defaultAlgorithm,
        token: {
          colorPrimary: accent,
          colorLink: accent,
          borderRadius: 10,
          fontSize: 14,
          fontFamily: `-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", "WenQuanYi Micro Hei", sans-serif`,
          colorBgLayout: mode === "dark" ? "#151714" : "#fafbf8",
          colorError: "#b44545",
        },
        components: {
          Layout: { headerBg: mode === "dark" ? "#1d201c" : "#ffffff", headerHeight: 56, headerPadding: "0 24px" },
          Menu: { itemSelectedBg: mode === "dark" ? "#26302a" : "#edf3e8", itemSelectedColor: accent },
          Table: { headerBg: mode === "dark" ? "#1d201c" : "#f3f4f0", cellPaddingBlock: 12, cellFontSize: 13 },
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

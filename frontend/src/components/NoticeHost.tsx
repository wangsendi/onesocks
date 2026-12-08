import { App } from "antd";
import { useEffect } from "react";
import { useStore } from "../store";

const key = "onesocks-notice";

export default function NoticeHost() {
  const { notification } = App.useApp();
  const notice = useStore((state) => state.notice);
  useEffect(() => {
    if (!notice) {
      notification.destroy();
      return;
    }
    const options = {
      key,
      message: <span style={{ whiteSpace: "pre-line", overflowWrap: "anywhere" }}>{notice.message}</span>,
      placement: "bottomRight" as const,
      duration: notice.error || notice.persistent ? 0 : 2.6,
    };
    if (notice.error) notification.error(options);
    else if (notice.persistent) notification.warning(options);
    else notification.success(options);
  }, [notice, notification]);
  return null;
}

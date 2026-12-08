import { Button, Typography, Card } from "antd";
import { useStore } from "../store";

export default function BootPanel() {
  const message = useStore((state) => state.bootMessage);
  const failed = useStore((state) => state.bootFailed);
  const start = useStore((state) => state.start);
  return (
    <Card style={{ width: "min(420px, calc(100% - 40px))", margin: "min(15vh, 140px) auto 48px" }} aria-live="polite">
      <Typography.Title level={4} style={{ marginBottom: 16 }}>onesocks</Typography.Title>
      <Typography.Title level={3} style={{ marginTop: 24 }}>
        {failed ? "暂时无法连接服务" : "正在连接服务"}
      </Typography.Title>
      <Typography.Text type="secondary">{message}</Typography.Text>
      {failed && (
        <Button type="primary" block style={{ marginTop: 24 }} onClick={() => void start()}>
          重新连接
        </Button>
      )}
    </Card>
  );
}

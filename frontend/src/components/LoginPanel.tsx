import { Alert, Button, Form, Input, Typography, Card } from "antd";
import { t } from "../i18n";
import { useStore } from "../store";

interface LoginValues {
  token: string;
}

export default function LoginPanel() {
  const error = useStore((state) => state.loginError);
  const pending = useStore((state) => state.loginPending);
  // Subscribed so a language switch re-renders this panel's copy.
  useStore((state) => state.lang);
  const login = useStore((state) => state.login);
  return (
    <Card style={{ width: "min(420px, calc(100% - 40px))", margin: "min(15vh, 140px) auto 48px" }} aria-live="polite">
      <Typography.Title level={4} style={{ marginBottom: 16 }}>onesocks</Typography.Title>
      <Typography.Title level={3} style={{ marginTop: 24 }}>
        {t("login.title")}
      </Typography.Title>
      {error && (
        <Alert type="error" showIcon message={error} style={{ marginTop: 12 }} />
      )}
      <Form<LoginValues>
        disabled={pending}
        layout="vertical"
        style={{ marginTop: 24 }}
        onFinish={(values) => void login(values.token)}
      >
        <Form.Item label={t("login.token")} name="token" rules={[{ required: true, message: t("login.tokenRequired") }]}>
          <Input autoComplete="off" spellCheck={false} />
        </Form.Item>
        <Button type="primary" htmlType="submit" loading={pending} block>
          {t("login.submit")}
        </Button>
      </Form>
    </Card>
  );
}

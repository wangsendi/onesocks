import { Alert, Form, Input, InputNumber, Modal, Typography } from "antd";
import { t } from "../i18n";
import { useStore } from "../store";

interface WarpValues {
  count?: number;
  name?: string;
}

export default function WarpModal() {
  const state = useStore();
  const [form] = Form.useForm<WarpValues>();
  return (
    <Modal
      title={t("warp.title")}
      open={state.warpOpen}
      centered
      width={480}
      onCancel={() => useStore.getState().closeDialog("warp")}
      maskClosable={false}
      keyboard={!state.busy}
      destroyOnHidden
      okText={t("warp.ok")}
      cancelText={t("action.cancel")}
      confirmLoading={state.busy}
      onOk={() => form.submit()}
    >
      <Form<WarpValues>
        form={form}
        layout="vertical"
        disabled={state.busy}
        initialValues={{ count: 5, name: "WARP" }}
        onFinish={(values) => useStore.getState().submitWarp(values.count ?? 0, values.name ?? "")}
      >
        <Form.Item label={t("warp.name")} name="name" rules={[{ required: true, message: t("warp.nameRequired") }]}>
          <Input maxLength={40} />
        </Form.Item>
        <Form.Item label={t("warp.count")} name="count" rules={[{ required: true, message: t("warp.countRequired") }]}>
          <InputNumber min={1} max={50} step={1} style={{ width: "100%" }} />
        </Form.Item>
        <Typography.Text type="secondary" style={{ fontSize: 12, display: "block" }}>
          {t("warp.help")}
        </Typography.Text>
        {state.warpFormError && (
          <Alert type="error" showIcon message={state.warpFormError} style={{ marginTop: 12 }} />
        )}
      </Form>
    </Modal>
  );
}

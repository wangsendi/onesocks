import { Alert, Form, InputNumber, Modal, Typography } from "antd";
import { useStore } from "../store";

interface WarpValues {
  count?: number;
}

export default function WarpModal() {
  const state = useStore();
  const [form] = Form.useForm<WarpValues>();
  return (
    <Modal
      title="注册 WARP 节点"
      open={state.warpOpen}
      onCancel={() => useStore.getState().closeDialog("warp")}
      maskClosable={false}
      keyboard={!state.busy}
      destroyOnHidden
      okText="注册并导入"
      cancelText="取消"
      confirmLoading={state.busy}
      onOk={() => form.submit()}
      width={430}
    >
      <Form<WarpValues>
        form={form}
        layout="vertical"
        disabled={state.busy}
        initialValues={{ count: 5 }}
        onFinish={(values) => useStore.getState().submitWarp(values.count ?? 0)}
      >
        <Form.Item label="注册数量" name="count" rules={[{ required: true, message: "请输入注册数量" }]}>
          <InputNumber min={1} max={50} step={1} style={{ width: "100%" }} />
        </Form.Item>
        <Typography.Text type="secondary" style={{ fontSize: 12, display: "block" }}>
          通过 Cloudflare 公开注册接口批量创建 WARP 身份，自动并入「WARP」订阅；已有节点会保留并顺延编号。
        </Typography.Text>
        {state.warpFormError && (
          <Alert type="error" showIcon message={state.warpFormError} style={{ marginTop: 12 }} />
        )}
      </Form>
    </Modal>
  );
}

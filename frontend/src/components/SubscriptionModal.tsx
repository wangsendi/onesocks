import { Alert, Collapse, Form, Input, Modal } from "antd";
import { useEffect, useState } from "react";
import { useStore } from "../store";

interface SubscriptionValues {
  name?: string;
  url?: string;
  interval?: string;
}

export default function SubscriptionModal() {
  const state = useStore();
  const editing = state.editing;
  const [form] = Form.useForm<SubscriptionValues>();
  const [advancedOpen, setAdvancedOpen] = useState(false);

  useEffect(() => {
    setAdvancedOpen(false);
  }, [editing]);

  return (
    <Modal
      title={editing ? "编辑订阅" : "添加订阅"}
      open={Boolean(editing)}
      onCancel={() => useStore.getState().closeDialog("subscription")}
      maskClosable={false}
      keyboard={!state.busy}
      destroyOnHidden
      okText={editing ? "保存修改" : "添加并拉取"}
      cancelText="取消"
      confirmLoading={state.busy}
      onOk={() => form.submit()}
    >
      <Form<SubscriptionValues>
        form={form}
        layout="vertical"
        disabled={state.busy}
        initialValues={{ name: editing?.name ?? "", url: editing?.url ?? "", interval: editing?.refresh_interval ?? "" }}
        onFinish={(values) =>
          useStore.getState().submitSubscription({
            name: (values.name ?? "").trim(),
            url: (values.url ?? "").trim(),
            interval: (values.interval ?? "").trim(),
            advancedOpen,
          })
        }
      >
        <Form.Item
          label="订阅链接"
          name="url"
          required={!editing}
          rules={editing ? [] : [{ required: true, message: "请输入订阅链接" }]}
          extra="支持 Clash / Mihomo、sing-box 和节点链接订阅，自动识别格式。"
        >
          <Input.TextArea rows={3} placeholder="https://…" autoComplete="off" spellCheck={false} />
        </Form.Item>
        <Form.Item label="订阅名称（可选）" name="name">
          <Input autoComplete="off" placeholder={editing ? "订阅名称" : "自动命名"} />
        </Form.Item>
        <Collapse
          style={{ marginTop: 26 }}
          activeKey={advancedOpen ? ["advanced"] : []}
          onChange={(keys) => setAdvancedOpen(keys.includes("advanced"))}
          items={[
            {
              key: "advanced",
              label: "更新设置",
              children: (
                <Form.Item label="自动更新间隔" name="interval">
                  <Input placeholder="6h" autoComplete="off" />
                </Form.Item>
              ),
            },
          ]}
        />
        {state.subFormError && (
          <Alert type="error" showIcon message={state.subFormError} style={{ marginTop: 12 }} />
        )}
      </Form>
    </Modal>
  );
}

import { Alert, Collapse, Form, Input, Modal } from "antd";
import { useEffect, useState } from "react";
import { t } from "../i18n";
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
      title={editing ? t("subForm.editTitle") : t("subForm.addTitle")}
      open={state.subFormOpen}
      centered
      width={480}
      onCancel={() => useStore.getState().closeDialog("subscription")}
      maskClosable={false}
      keyboard={!state.busy}
      destroyOnHidden
      okText={editing ? t("subForm.save") : t("subForm.add")}
      cancelText={t("action.cancel")}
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
          label={t("subForm.url")}
          name="url"
          required={!editing}
          rules={editing ? [] : [{ required: true, message: t("subForm.urlRequired") }]}
          extra={t("subForm.urlExtra")}
        >
          <Input.TextArea rows={3} placeholder="https://…" autoComplete="off" spellCheck={false} />
        </Form.Item>
        <Form.Item label={t("subForm.name")} name="name">
          <Input autoComplete="off" placeholder={editing ? t("subForm.namePlaceholderEdit") : t("subForm.namePlaceholderAdd")} />
        </Form.Item>
        <Collapse
          style={{ marginTop: 26 }}
          activeKey={advancedOpen ? ["advanced"] : []}
          onChange={(keys) => setAdvancedOpen(keys.includes("advanced"))}
          items={[
            {
              key: "advanced",
              label: t("subForm.advanced"),
              children: (
                <Form.Item label={t("subForm.interval")} name="interval">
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

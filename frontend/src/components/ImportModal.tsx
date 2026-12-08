import { Alert, Form, Input, Modal } from "antd";
import { t } from "../i18n";
import { useStore } from "../store";

interface ImportValues {
  name?: string;
  content?: string;
}

// Paste-import dialog: turns provider node dumps into a manual subscription.
// Parse failures keep the dialog open and surface the backend diagnostics in
// the alert below the form; partial parses close it and list the warnings in
// the success notice.
export default function ImportModal() {
  const state = useStore();
  const [form] = Form.useForm<ImportValues>();
  return (
    <Modal
      title={t("import.title")}
      open={state.importOpen}
      centered
      width={560}
      onCancel={() => useStore.getState().closeDialog("import")}
      maskClosable={false}
      keyboard={!state.busy}
      destroyOnHidden
      okText={t("import.ok")}
      cancelText={t("action.cancel")}
      confirmLoading={state.busy}
      onOk={() => form.submit()}
    >
      <Form<ImportValues>
        form={form}
        layout="vertical"
        disabled={state.busy}
        initialValues={{ name: "", content: "" }}
        onFinish={(values) =>
          useStore.getState().submitImport({
            name: (values.name ?? "").trim(),
            content: values.content ?? "",
          })
        }
      >
        <Form.Item label={t("subForm.name")} name="name">
          <Input autoComplete="off" placeholder={t("import.namePlaceholder")} />
        </Form.Item>
        <Form.Item
          label={t("import.content")}
          name="content"
          required
          rules={[{ required: true, message: t("import.contentRequired") }]}
          extra={t("import.contentExtra")}
        >
          <Input.TextArea
            autoSize={{ minRows: 10, maxRows: 16 }}
            placeholder={t("import.placeholder")}
            spellCheck={false}
            style={{ fontFamily: "ui-monospace, monospace", fontSize: 12 }}
          />
        </Form.Item>
        {state.importFormError && (
          <Alert type="error" showIcon message={state.importFormError} style={{ marginTop: 12 }} />
        )}
      </Form>
    </Modal>
  );
}

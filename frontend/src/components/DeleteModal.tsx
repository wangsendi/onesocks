import { Alert, Modal, Typography } from "antd";
import { t } from "../i18n";
import { useStore } from "../store";

export default function DeleteModal() {
  const state = useStore();
  const subscription = state.deleting;
  return (
    <Modal
      title={t("delete.title")}
      open={Boolean(subscription)}
      centered
      width={480}
      onCancel={() => useStore.getState().closeDialog("delete")}
      maskClosable={false}
      keyboard={!state.busy}
      destroyOnHidden
      okText={t("delete.ok")}
      cancelText={t("action.cancel")}
      okButtonProps={{ danger: true }}
      confirmLoading={state.busy}
      onOk={() => useStore.getState().submitDelete()}
    >
      <Typography.Text style={{ display: "block", marginTop: 24, overflowWrap: "anywhere" }}>
        {t("delete.confirm", { name: subscription?.name ?? "" })}
      </Typography.Text>
      {state.deleteFormError && (
        <Alert type="error" showIcon message={state.deleteFormError} style={{ marginTop: 12 }} />
      )}
    </Modal>
  );
}

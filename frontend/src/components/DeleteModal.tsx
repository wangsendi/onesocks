import { Alert, Modal, Typography } from "antd";
import { useStore } from "../store";

export default function DeleteModal() {
  const state = useStore();
  const subscription = state.deleting;
  return (
    <Modal
      title="删除订阅"
      open={Boolean(subscription)}
      onCancel={() => useStore.getState().closeDialog("delete")}
      maskClosable={false}
      keyboard={!state.busy}
      destroyOnHidden
      okText="删除订阅"
      cancelText="取消"
      okButtonProps={{ danger: true }}
      confirmLoading={state.busy}
      onOk={() => useStore.getState().submitDelete()}
      width={430}
    >
      <Typography.Text style={{ display: "block", marginTop: 24, overflowWrap: "anywhere" }}>
        确定删除「{subscription?.name}」？
      </Typography.Text>
      {state.deleteFormError && (
        <Alert type="error" showIcon message={state.deleteFormError} style={{ marginTop: 12 }} />
      )}
    </Modal>
  );
}

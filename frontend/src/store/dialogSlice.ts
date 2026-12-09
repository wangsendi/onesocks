// Dialog slice: the node detail panel, the modal forms and their per-dialog
// errors, and the shared mutate pipeline every submit action funnels through.

import { api } from "../api";
import type { ApiError } from "../api";
import { t } from "../i18n";
import type { MutationResult } from "../types";
import type { DialogState, MutateArgs, SliceGet, SliceSet } from "./types";

export function createDialogSlice(set: SliceSet, get: SliceGet): DialogState {
  return {
    detailID: "",
    detailPage: "connection",
    format: "link",
    socksAddress: "",
    socksPassword: "",
    editing: null,
    subFormOpen: false,
    deleting: null,
    warpOpen: false,
    importOpen: false,
    subFormError: "",
    warpFormError: "",
    deleteFormError: "",
    importFormError: "",
    pendingRefresh: null,

    openDetail(id, page) {
      set({ detailID: id, detailPage: page });
    },

    closeDetail() {
      set({ detailID: "" });
    },

    setDetailPage(page) {
      set({ detailPage: page });
    },

    setFormat(format) {
      set({ format });
    },

    setSocksAddress(value) {
      set({ socksAddress: value });
    },

    setSocksPassword(value) {
      set({ socksPassword: value });
    },

    openSubscriptionForm(subscription = null) {
      if (get().busy) return;
      set({ editing: subscription, subFormOpen: true, subFormError: "" });
    },

    openDeleteForm(subscription) {
      if (get().busy) return;
      set({ deleting: subscription, deleteFormError: "" });
    },

    openWarpForm() {
      if (get().busy) return;
      set({ warpOpen: true, warpFormError: "" });
    },

    openImportForm() {
      if (get().busy) return;
      set({ importOpen: true, importFormError: "" });
    },

    closeDialog(dialog) {
      if (dialog === "subscription") set({ editing: null, subFormOpen: false });
      if (dialog === "delete") set({ deleting: null });
      if (dialog === "warp") set({ warpOpen: false });
      if (dialog === "import") set({ importOpen: false });
    },

    setFormError(dialog, message) {
      if (dialog === "subscription") set({ subFormError: message });
      if (dialog === "warp") set({ warpFormError: message });
      if (dialog === "delete") set({ deleteFormError: message });
      if (dialog === "import") set({ importFormError: message });
    },

    submitSubscription({ name, url, interval, advancedOpen }) {
      const editing = get().editing;
      const input: Record<string, string> = {};
      if (name) input.name = name;
      if (url) input.url = url;
      if (interval || advancedOpen) input.refresh_interval = interval;
      set({ subFormError: "" });
      void get().mutate({
        path: editing ? "/api/subscriptions/" + encodeURIComponent(editing.id) : "/api/subscriptions",
        init: { method: editing ? "PATCH" : "POST", body: JSON.stringify(input) },
        success: editing ? t("notice.subSaved") : (result) => t("notice.subAdded", { count: result.subscription.node_count }),
        dialog: "subscription",
        errorID: true,
      });
    },

    submitImport({ name, content }) {
      set({ importFormError: "" });
      void get().mutate({
        path: "/api/subscriptions/import",
        init: { method: "POST", body: JSON.stringify({ name, content }) },
        success: (result) => t("notice.imported", { count: result.subscription.node_count }),
        dialog: "import",
        errorID: true,
        clearSelection: true,
      });
    },

    submitDelete() {
      const deleting = get().deleting;
      if (!deleting) return;
      set({ deleteFormError: "" });
      void get().mutate({
        path: "/api/subscriptions/" + encodeURIComponent(deleting.id),
        init: { method: "DELETE" },
        success: t("notice.subDeleted"),
        dialog: "delete",
        errorID: true,
      });
    },

    submitWarp(count) {
      const value = Math.trunc(Number(count)) || 0;
      set({ warpFormError: "" });
      void get().mutate({
        path: "/api/warp/register",
        init: { method: "POST", body: JSON.stringify({ count: value }) },
        success: (result) => t("notice.warpDone", { count: result.subscription.node_count }),
        dialog: "warp",
        errorID: true,
      });
    },

    refreshSubscription(subscription) {
      void get().mutate({
        path: "/api/subscriptions/" + encodeURIComponent(subscription.id) + "/refresh",
        init: { method: "POST" },
        success: (result) => t("notice.subRefreshed", { count: result.subscription.node_count }),
        refreshID: subscription.id,
      });
    },

    async mutate({ path, init, success, dialog, errorID, refreshID, clearSelection }: MutateArgs) {
      if (get().busy) return;
      const session = get().session;
      set({ busy: true, pendingRefresh: refreshID || null });
      get().notify("");
      try {
        const result = await api<MutationResult>(path, init);
        // A 204 response resolves as null (DELETE); it is still a success —
        // only a session change aborts the close-and-reload flow.
        if (session !== get().session) return;
        if (dialog) get().closeDialog(dialog);
        const warnings = result?.warnings || [];
        const message = typeof success === "function" ? success(result as MutationResult) : success;
        // Parser and refresh diagnostics arrive verbatim from the backend; the
        // label keeps them from reading like part of the success line.
        get().notify(
          message + (warnings.length ? "\n" + t("notice.warnings") + "\n" + warnings.join("\n") : ""),
          false,
          warnings.length > 0,
        );
        if (clearSelection) {
          get().clearNodeSelection();
          get().clearSubSelection();
        }
        try {
          await get().loadData();
          // Creating or importing a subscription on the nodes page switches the
          // subscription filter to it, so the fresh nodes are what the user sees.
          if (result && init.method === "POST" && (path === "/api/subscriptions" || path === "/api/subscriptions/import") && get().page === "nodes") {
            get().setFilter("subscription", result.subscription.id);
          }
        } catch (error) {
          if (!(error as ApiError).unauthorized) get().notify(t("notice.reloadFailed", { message, error: (error as Error).message }), true);
        }
      } catch (error) {
        if (!(error as ApiError).unauthorized && session === get().session) {
          if (errorID && dialog) get().setFormError(dialog, (error as Error).message);
          else {
            get().notify((error as Error).message, true);
            try {
              await get().loadData();
            } catch {
              /* Keep the original operation error visible. */
            }
          }
        }
      } finally {
        if (session === get().session) set({ busy: false, pendingRefresh: null });
      }
    },
  };
}

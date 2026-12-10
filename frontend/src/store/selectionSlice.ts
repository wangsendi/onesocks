// Selection slice: the two tables' row selections plus the batch actions that
// operate on them (enable/disable nodes, refresh and delete subscriptions).

import { requestNodesDetour, requestNodesEnabled, requestSubscriptionsDelete, requestSubscriptionsRefresh } from "../api";
import type { ApiError } from "../api";
import { t } from "../i18n";
import type { MsgKey } from "../i18n";
import type { NodeInfo } from "../types";
import type { SelectionState, SliceGet, SliceSet } from "./types";

// Backend detour validation failures arrive with these error codes in the
// standard {"error":{code,message}} body; known ones translate, any other
// error keeps the server's message.
const detourErrors: Record<string, MsgKey> = {
  cycle_detected: "notice.detourCycle",
  target_disabled: "notice.detourTargetDisabled",
  invalid_input: "notice.detourInvalid",
};

export function createSelectionSlice(set: SliceSet, get: SliceGet): SelectionState {
  return {
    nodeSelection: [],
    subSelection: [],
    enabling: {},

    setNodeSelection(ids) {
      set({ nodeSelection: ids });
    },

    clearNodeSelection() {
      set({ nodeSelection: [] });
    },

    setSubSelection(ids) {
      set({ subSelection: ids });
    },

    clearSubSelection() {
      set({ subSelection: [] });
    },

    // Optimistic enable/disable: the affected rows flip immediately and roll back
    // when the batch call fails; the outcome surfaces through the notice system.
    async setNodesEnabled(ids, enabled) {
      if (get().busy || !ids.length) return false;
      const session = get().session;
      const idSet = new Set(ids);
      // Per-id snapshots of the pre-toggle value: the rollback restores only the
      // enabled field, so probe results landing meanwhile are not clobbered.
      const before = new Map(
        get()
          .nodes.filter((node) => idSet.has(node.id))
          .map((node) => [node.id, node.enabled]),
      );
      const enabling: Record<string, true> = {};
      for (const id of ids) enabling[id] = true;
      set((state) => ({ busy: true, enabling, nodes: state.nodes.map((node) => (idSet.has(node.id) ? { ...node, enabled } : node)) }));
      get().notify("");
      try {
        const result = await requestNodesEnabled(ids, enabled);
        if (session !== get().session) return false;
        const message = t(enabled ? "notice.nodesEnabled" : "notice.nodesDisabled", { count: result?.updated ?? ids.length });
        get().notify(message);
        try {
          await get().loadData();
        } catch (error) {
          if (!(error as ApiError).unauthorized) get().notify(t("notice.reloadFailed", { message, error: (error as Error).message }), true);
        }
        return true;
      } catch (error) {
        if ((error as ApiError).unauthorized || session !== get().session) return false;
        set((state) => ({ nodes: state.nodes.map((node) => (before.has(node.id) ? { ...node, enabled: before.get(node.id)! } : node)) }));
        get().notify(t("notice.nodesEnableFailed", { message: (error as Error).message }), true);
        try {
          await get().loadData();
        } catch {
          /* The optimistic rollback stays visible until the next sync. */
        }
        return false;
      } finally {
        if (session === get().session) set({ busy: false, enabling: {} });
      }
    },

    // Optimistic chained-proxy (前置) assignment over a batch of nodes: the
    // detour field flips immediately and rolls back when the call fails, the
    // same way setNodesEnabled does. A detour persists once set, so success
    // clears nothing.
    async setNodesDetour(ids, target) {
      if (get().busy || !ids.length) return false;
      const session = get().session;
      const idSet = new Set(ids);
      // Per-id snapshots of the pre-call value (absent = no detour), so the
      // rollback restores only the detour field and probe results landing
      // meanwhile are not clobbered.
      const before = new Map(
        get()
          .nodes.filter((node) => idSet.has(node.id))
          .map((node) => [node.id, node.detour]),
      );
      const withDetour = (node: NodeInfo, value: string | undefined): NodeInfo => {
        const next = { ...node };
        if (value) next.detour = value;
        else delete next.detour;
        return next;
      };
      set((state) => ({ busy: true, nodes: state.nodes.map((node) => (idSet.has(node.id) ? withDetour(node, target) : node)) }));
      get().notify("");
      try {
        await requestNodesDetour(ids, target);
        if (session !== get().session) return false;
        const message = t(target ? "notice.detourSet" : "notice.detourCleared");
        get().notify(message);
        try {
          await get().loadData();
        } catch (error) {
          if (!(error as ApiError).unauthorized) get().notify(t("notice.reloadFailed", { message, error: (error as Error).message }), true);
        }
        return true;
      } catch (error) {
        if ((error as ApiError).unauthorized || session !== get().session) return false;
        set((state) => ({ nodes: state.nodes.map((node) => (before.has(node.id) ? withDetour(node, before.get(node.id)) : node)) }));
        const named = detourErrors[(error as ApiError).code || ""];
        get().notify(t("notice.detourFailed", { message: named ? t(named) : (error as Error).message }), true);
        try {
          await get().loadData();
        } catch {
          /* The optimistic rollback stays visible until the next sync. */
        }
        return false;
      } finally {
        if (session === get().session) set({ busy: false });
      }
    },

    async refreshSubscriptions(ids) {
      if (get().busy || !ids.length) return false;
      const session = get().session;
      set({ busy: true });
      get().notify("");
      try {
        const result = await requestSubscriptionsRefresh(ids);
        // A 204 would resolve as null; it still counts as a success — only a
        // session change aborts the merge-and-reload flow.
        if (session !== get().session) return false;
        const refreshed = result?.subscriptions || [];
        const errors = result?.errors || [];
        const warnings = result?.warnings || [];
        // The response carries the refreshed items; merging them keeps the counts
        // and sync states current even when the reload below is slow or fails.
        const byID = new Map(refreshed.map((sub) => [sub.id, sub]));
        set((state) => ({ subscriptions: state.subscriptions.map((sub) => byID.get(sub.id) || sub) }));
        const message = t("notice.subsRefreshed", { count: refreshed.length });
        const failure = errors.length ? "\n" + t("notice.subsRefreshPartial", { count: errors.length, errors: errors.join("\n") }) : "";
        const hints = warnings.length ? "\n" + t("notice.warnings") + "\n" + warnings.join("\n") : "";
        get().notify(message + failure + hints, false, errors.length + warnings.length > 0);
        try {
          await get().loadData();
        } catch (error) {
          if (!(error as ApiError).unauthorized) get().notify(t("notice.reloadFailed", { message, error: (error as Error).message }), true);
        }
        return true;
      } catch (error) {
        if ((error as ApiError).unauthorized || session !== get().session) return false;
        get().notify(t("notice.subsRefreshFailed", { message: (error as Error).message }), true);
        try {
          await get().loadData();
        } catch {
          /* Keep the original operation error visible. */
        }
        return false;
      } finally {
        if (session === get().session) set({ busy: false });
      }
    },

    async deleteSubscriptions(ids) {
      if (get().busy || !ids.length) return false;
      const session = get().session;
      set({ busy: true });
      get().notify("");
      try {
        const result = await requestSubscriptionsDelete(ids);
        if (session !== get().session) return false;
        const message = t("notice.subsDeleted", { count: result?.deleted ?? ids.length });
        get().notify(message);
        try {
          await get().loadData();
        } catch (error) {
          if (!(error as ApiError).unauthorized) get().notify(t("notice.reloadFailed", { message, error: (error as Error).message }), true);
        }
        return true;
      } catch (error) {
        if ((error as ApiError).unauthorized || session !== get().session) return false;
        get().notify(t("notice.subsDeleteFailed", { message: (error as Error).message }), true);
        try {
          await get().loadData();
        } catch {
          /* Keep the original operation error visible. */
        }
        return false;
      } finally {
        if (session === get().session) set({ busy: false });
      }
    },
  };
}

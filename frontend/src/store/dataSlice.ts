// Data slice: the server data cache (config, status, nodes, subscriptions),
// its generation counter and sync health, plus the busy flag that mutates
// across all slices respect.

import { api } from "../api";
import type { ApiError } from "../api";
import { t } from "../i18n";
import type { Config, NodeList, Status, SubscriptionList } from "../types";
import { defaultAddress } from "../utils";
import type { DataState, SliceGet, SliceSet, StoreState } from "./types";

export function createDataSlice(set: SliceSet, get: SliceGet): DataState {
  return {
    config: null,
    status: null,
    disconnected: false,
    nodes: [],
    subscriptions: [],
    generation: 0,
    loading: false,
    busy: false,

    loadData: async () => {
      const session = get().session;
      set({ loading: true });
      try {
        const [config, status, nodes, subscriptions] = await Promise.all([
          api<Config>("/api/config"),
          api<Status>("/api/status"),
          api<NodeList>("/api/nodes"),
          api<SubscriptionList>("/api/subscriptions"),
        ]);
        if (session !== get().session) return false;
        const patch: Partial<StoreState> = { status: status!, disconnected: false };
        if (!get().config && config) {
          patch.socksAddress = defaultAddress(config.socks_listen);
          patch.socksPassword = config.socks_password || "anything";
        }
        patch.config = config;
        const previous = new Map(get().nodes.map((node) => [node.id, node]));
        patch.nodes = (nodes?.items || []).map((node) => {
          const merged = { ...node, enabled: node.enabled !== false };
          const old = previous.get(node.id);
          const oldLatency = old?.latency;
          if (oldLatency && (!merged.latency || Date.parse(oldLatency.checked_at) > Date.parse(merged.latency.checked_at))) {
            merged.latency = oldLatency;
          }
          const oldCheck = old?.ip_check;
          if (oldCheck && (!merged.ip_check || Date.parse(oldCheck.checked_at) > Date.parse(merged.ip_check.checked_at))) {
            merged.ip_check = oldCheck;
          }
          return merged;
        });
        const detailID = get().detailID;
        patch.detailID = detailID && patch.nodes.some((node) => node.id === detailID) ? detailID : "";
        // A selection whose rows disappeared (deleted subscription, refreshed
        // feed) cannot be acted on any more; pruning keeps the batch bars honest.
        const nodeIDs = new Set(patch.nodes.map((node) => node.id));
        patch.nodeSelection = get().nodeSelection.filter((id) => nodeIDs.has(id));
        patch.subSelection = get().subSelection.filter((id) => (subscriptions?.items || []).some((sub) => sub.id === id));
        patch.subscriptions = subscriptions?.items || [];
        patch.generation = nodes?.generation ?? get().generation;
        set(patch);
        return true;
      } finally {
        if (session === get().session) set({ loading: false });
      }
    },

    reload: async () => {
      try {
        await get().loadData();
        get().notify(t("notice.listUpdated"));
      } catch (error) {
        if (!(error as ApiError).unauthorized) {
          set({ disconnected: true });
          get().notify(t("notice.loadFailed", { message: (error as Error).message }), true);
        }
      }
    },

    pollTick: async () => {
      const { loading, busy, session } = get();
      if (document.hidden || loading || busy) return;
      try {
        const status = await api<Status>("/api/status");
        if (session === get().session) set({ status: status!, disconnected: false });
      } catch (error) {
        if (!(error as ApiError).unauthorized && session === get().session) set({ disconnected: true });
      }
    },
  };
}

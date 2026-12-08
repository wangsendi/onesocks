import { create } from "zustand";
import { api, requestNodesEnabled, requestSubscriptionsDelete, requestSubscriptionsRefresh, setUnauthorizedHandler } from "./api";
import { applyLang, currentLang, t } from "./i18n";
import type { Lang } from "./i18n";
import type { ApiError } from "./api";
import type { Config, MutationResult, NodeInfo, NodeList, ProbeKind, Status, SubscriptionInfo, SubscriptionList } from "./types";
import { defaultAddress } from "./utils";

export type View = "boot" | "login" | "app";
export type PageName = "nodes" | "subscriptions";
export type DialogName = "subscription" | "delete" | "warp" | "import";
export type DetailPage = "connection" | "diagnostics";

export interface Filters {
  search: string;
  subscription: string;
  protocol: string;
  country: string;
  latencyStatus: string;
  ipStatus: string;
  latencyMax: string;
  scoreMax: string;
  sort: string;
}

export interface BatchJob {
  kind: ProbeKind;
  incompleteOnly: boolean;
  done: number;
  failed: number;
  stopped: boolean;
}

export interface Notice {
  message: string;
  error: boolean;
  persistent: boolean;
  seq: number;
}

export interface StoreState {
  view: View;
  bootMessage: string;
  bootFailed: boolean;
  session: number;
  token: string;
  loginPending: boolean;
  loginError: string;
  theme: "light" | "dark";
  lang: Lang;
  config: Config | null;
  status: Status | null;
  disconnected: boolean;
  nodes: NodeInfo[];
  subscriptions: SubscriptionInfo[];
  // Multi-select state for the two tables, keyed by row id and kept in the
  // store so it survives pagination, filters and page switches.
  nodeSelection: string[];
  subSelection: string[];
  // Node ids with an in-flight enable/disable call; the row switch shows a
  // spinner from this map while the optimistic update is being confirmed.
  enabling: Record<string, true>;
  generation: number;
  loading: boolean;
  busy: boolean;
  page: PageName;
  nodePage: number;
  pageSize: number;
  probes: Record<string, true>;
  batch: BatchJob | null;
  probeProgress: string;
  lastSync: string;
  detailID: string;
  detailPage: DetailPage;
  format: "link" | "curl";
  socksAddress: string;
  socksPassword: string;
  editing: SubscriptionInfo | null;
  subFormOpen: boolean;
  deleting: SubscriptionInfo | null;
  warpOpen: boolean;
  importOpen: boolean;
  subFormError: string;
  warpFormError: string;
  deleteFormError: string;
  importFormError: string;
  pendingRefresh: string | null;
  filters: Filters;
  filtersOpen: boolean;
  notice: Notice | null;
  start(): Promise<void>;
  login(raw: string): Promise<void>;
  showLogin(message?: string): void;
  loadData(): Promise<boolean>;
  reload(): Promise<void>;
  pollTick(): Promise<void>;
  switchPage(page: PageName): void;
  setFilter(key: keyof Filters, value: string): void;
  resetFilters(): void;
  setNodePage(page: number): void;
  setPageSize(size: number): void;
  toggleFilters(open?: boolean): void;
  openDetail(id: string, page: DetailPage): void;
  closeDetail(): void;
  setDetailPage(page: DetailPage): void;
  setFormat(format: "link" | "curl"): void;
  setSocksAddress(value: string): void;
  setSocksPassword(value: string): void;
  openSubscriptionForm(subscription?: SubscriptionInfo | null): void;
  openDeleteForm(subscription: SubscriptionInfo): void;
  openWarpForm(): void;
  openImportForm(): void;
  closeDialog(dialog: DialogName): void;
  setFormError(dialog: DialogName, message: string): void;
  submitSubscription(input: { name: string; url: string; interval: string; advancedOpen: boolean }): void;
  submitImport(input: { name: string; content: string }): void;
  submitDelete(): void;
  submitWarp(count: number): void;
  refreshSubscription(subscription: SubscriptionInfo): void;
  setNodeSelection(ids: string[]): void;
  clearNodeSelection(): void;
  setSubSelection(ids: string[]): void;
  clearSubSelection(): void;
  setNodesEnabled(ids: string[], enabled: boolean): Promise<boolean>;
  refreshSubscriptions(ids: string[]): Promise<boolean>;
  deleteSubscriptions(ids: string[]): Promise<boolean>;
  notify(message: string, error?: boolean, persistent?: boolean): void;
  stopProbes(): void;
  toggleTheme(): void;
  setLanguage(lang: Lang): void;
  mutate(args: MutateArgs): Promise<void>;
}

const tokenKey = "onesocks.apiToken";
const themeKey = "onesocks.theme";

export function savedToken(value?: string): string {
  try {
    if (value === undefined) return sessionStorage.getItem(tokenKey) || "";
    if (value) sessionStorage.setItem(tokenKey, value);
    else sessionStorage.removeItem(tokenKey);
  } catch {
    /* The current session also works without browser storage. */
  }
  return "";
}

function initialTheme(): "light" | "dark" {
  try {
    const saved = localStorage.getItem(themeKey);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    /* Fall back to the system preference. */
  }
  return matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export const probeControllers = new Map<string, AbortController>();

const emptyFilters = (): Filters => ({
  search: "",
  subscription: "",
  protocol: "",
  country: "",
  latencyStatus: "",
  ipStatus: "",
  latencyMax: "",
  scoreMax: "",
  sort: "",
});

interface MutateArgs {
  path: string;
  init: RequestInit;
  success: string | ((result: MutationResult) => string);
  dialog?: DialogName;
  errorID?: boolean;
  refreshID?: string;
  // Importing nodes invalidates any row selection on either page, because the
  // freshly imported subscription is the thing the user wants to look at.
  clearSelection?: boolean;
}

export const useStore = create<StoreState>((set, get) => ({
  view: "boot",
  bootMessage: t("boot.loading"),
  bootFailed: false,
  session: 0,
  token: "",
  loginPending: false,
  loginError: "",
  theme: initialTheme(),
  lang: currentLang(),
  config: null,
  status: null,
  disconnected: false,
  nodes: [],
  subscriptions: [],
  nodeSelection: [],
  subSelection: [],
  enabling: {},
  generation: 0,
  loading: false,
  busy: false,
  page: "nodes",
  nodePage: 1,
  pageSize: 20,
  probes: {},
  batch: null,
  probeProgress: "",
  lastSync: "",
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
  filters: emptyFilters(),
  filtersOpen: false,
  notice: null,

  notify(message, error = false, persistent = false) {
    if (!message) {
      set({ notice: null });
      return;
    }
    set((state) => ({ notice: { message, error, persistent, seq: (state.notice?.seq ?? 0) + 1 } }));
  },

  start: async () => {
    set({ view: "boot", bootFailed: false, bootMessage: t("boot.loading") });
    set({ token: savedToken() });
    try {
      if (await get().loadData()) set({ view: "app" });
    } catch (error) {
      if ((error as ApiError).unauthorized) return;
      set({ bootFailed: true, bootMessage: (error as Error).message });
    }
  },

  login: async (raw) => {
    const attempt = get().session + 1;
    const token = raw.trim();
    set({ session: attempt, token, loginPending: true, loginError: "" });
    try {
      if (await get().loadData()) {
        savedToken(token);
        get().notify("");
        set({ view: "app" });
      }
    } catch (error) {
      if (!(error as ApiError).unauthorized && attempt === get().session) set({ loginError: (error as Error).message });
    } finally {
      set({ loginPending: false });
    }
  },

  showLogin(message = "") {
    get().stopProbes();
    set({
      session: get().session + 1,
      token: "",
      loginError: message,
      view: "login",
      config: null,
      nodes: [],
      subscriptions: [],
      nodeSelection: [],
      subSelection: [],
      enabling: {},
      detailID: "",
      loading: false,
      busy: false,
      pendingRefresh: null,
      probes: {},
      batch: null,
      probeProgress: "",
      filters: emptyFilters(),
      nodePage: 1,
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
      notice: null,
    });
    savedToken("");
  },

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
      patch.lastSync = "更新于 " + new Date().toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" });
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

  switchPage(page) {
    set({ page });
  },

  setFilter(key, value) {
    set((state) => ({ filters: { ...state.filters, [key]: value }, nodePage: 1 }));
  },

  resetFilters() {
    set({ filters: emptyFilters(), nodePage: 1 });
  },

  setNodePage(page) {
    set({ nodePage: page });
  },

  setPageSize(size) {
    set({ pageSize: size, nodePage: 1 });
  },

  toggleFilters(open) {
    set((state) => ({ filtersOpen: open ?? !state.filtersOpen }));
  },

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

  stopProbes() {
    const batch = get().batch;
    if (batch) batch.stopped = true;
    for (const controller of probeControllers.values()) controller.abort();
  },

  toggleTheme() {
    const theme = get().theme === "dark" ? "light" : "dark";
    set({ theme });
    try {
      localStorage.setItem(themeKey, theme);
    } catch {
      /* Theme still applies for this session. */
    }
  },

  setLanguage(lang) {
    applyLang(lang);
    set({ lang });
  },
}));

setUnauthorizedHandler((message) => useStore.getState().showLogin(message));

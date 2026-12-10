// Shared store types: each slice declares its state-and-actions interface
// here, and they compose into the single StoreState exposed by the combined
// zustand store. Slice files never import each other — cross-slice calls go
// through get(), so the only thing they share is this module.

import type { Config, MutationResult, NodeInfo, ProbeKind, Status, SubscriptionInfo } from "../types";
import type { Lang } from "../i18n";

type View = "boot" | "login" | "app";
export type PageName = "nodes" | "subscriptions";
export type DialogName = "subscription" | "delete" | "warp" | "import";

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
  done: number;
  failed: number;
  stopped: boolean;
}

interface Notice {
  message: string;
  error: boolean;
  persistent: boolean;
  seq: number;
}

export function emptyFilters(): Filters {
  return {
    search: "",
    subscription: "",
    protocol: "",
    country: "",
    latencyStatus: "",
    ipStatus: "",
    latencyMax: "",
    scoreMax: "",
    sort: "",
  };
}

export interface MutateArgs {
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

// The set/get handed to every slice creator: the combined store's setState and
// getState, so a slice may patch any slice's fields and read the whole state.
export type SliceSet = (partial: Partial<StoreState> | ((state: StoreState) => Partial<StoreState>)) => void;
export type SliceGet = () => StoreState;

// sessionSlice: boot flow, token login/logout, theme and language, plus the
// notice host every other slice reports through.
export interface SessionState {
  view: View;
  bootMessage: string;
  bootFailed: boolean;
  session: number;
  token: string;
  loginPending: boolean;
  loginError: string;
  theme: "light" | "dark";
  lang: Lang;
  notice: Notice | null;
  start(): Promise<void>;
  login(raw: string): Promise<void>;
  showLogin(message?: string): void;
  notify(message: string, error?: boolean, persistent?: boolean): void;
  toggleTheme(): void;
  setLanguage(lang: Lang): void;
}

// dataSlice: the server data cache, sync health and the busy flag shared by
// every mutating action.
export interface DataState {
  config: Config | null;
  status: Status | null;
  disconnected: boolean;
  nodes: NodeInfo[];
  subscriptions: SubscriptionInfo[];
  generation: number;
  loading: boolean;
  busy: boolean;
  loadData(): Promise<boolean>;
  reload(): Promise<void>;
  pollTick(): Promise<void>;
}

// probesSlice: batch probe bookkeeping and the abort-controller registry used
// by the probe runner.
export interface ProbeState {
  probes: Record<string, true>;
  batch: BatchJob | null;
  probeProgress: string;
  stopProbes(): void;
}

// selectionSlice: table row selections plus the batch actions over them.
export interface SelectionState {
  // Multi-select state for the two tables, keyed by row id and kept in the
  // store so it survives pagination, filters and page switches.
  nodeSelection: string[];
  subSelection: string[];
  // Node ids with an in-flight enable/disable call; the row switch shows a
  // spinner from this map while the optimistic update is being confirmed.
  enabling: Record<string, true>;
  setNodeSelection(ids: string[]): void;
  clearNodeSelection(): void;
  setSubSelection(ids: string[]): void;
  clearSubSelection(): void;
  setNodesEnabled(ids: string[], enabled: boolean): Promise<boolean>;
  // Chained-proxy (前置) batch assignment; an empty target clears the detour.
  setNodesDetour(ids: string[], target: string): Promise<boolean>;
  refreshSubscriptions(ids: string[]): Promise<boolean>;
  deleteSubscriptions(ids: string[]): Promise<boolean>;
}

// dialogSlice: the node detail panel, the modal forms and their errors, and
// the shared mutate pipeline every submit action funnels through.
export interface DialogState {
  // The open node of the maskless detail drawer ("" when closed), plus the
  // read-only connection values the drawer and the node export share. They are
  // seeded from the config and not editable in the UI.
  detailID: string;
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
  openDetail(id: string): void;
  closeDetail(): void;
  setFormat(format: "link" | "curl"): void;
  openSubscriptionForm(subscription?: SubscriptionInfo | null): void;
  openDeleteForm(subscription: SubscriptionInfo): void;
  openWarpForm(): void;
  openImportForm(): void;
  closeDialog(dialog: DialogName): void;
  setFormError(dialog: DialogName, message: string): void;
  submitSubscription(input: { name: string; url: string; interval: string; advancedOpen: boolean }): void;
  submitImport(input: { name: string; content: string }): void;
  submitDelete(): void;
  submitWarp(count: number, name: string): void;
  refreshSubscription(subscription: SubscriptionInfo): void;
  mutate(args: MutateArgs): Promise<void>;
}

// filterSlice: the node filters, page switching and node-table pagination
// (filters and pagination reset each other, so they stay together).
export interface FilterState {
  page: PageName;
  nodePage: number;
  pageSize: number;
  filters: Filters;
  filtersOpen: boolean;
  switchPage(page: PageName): void;
  setFilter(key: keyof Filters, value: string): void;
  resetFilters(): void;
  setNodePage(page: number): void;
  setPageSize(size: number): void;
  toggleFilters(open?: boolean): void;
}

export type StoreState = SessionState & DataState & ProbeState & SelectionState & DialogState & FilterState;

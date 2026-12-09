// Session slice: boot flow, token login/logout, theme and language, plus the
// notice host every other slice reports through.

import type { ApiError } from "../api";
import { applyLang, currentLang, t } from "../i18n";
import { emptyFilters } from "./types";
import type { SessionState, SliceGet, SliceSet } from "./types";

const tokenKey = "onesocks.apiToken";
const themeKey = "onesocks.theme";

function savedToken(value?: string): string {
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

export function createSessionSlice(set: SliceSet, get: SliceGet): SessionState {
  return {
    view: "boot",
    bootMessage: t("boot.loading"),
    bootFailed: false,
    session: 0,
    token: "",
    loginPending: false,
    loginError: "",
    theme: initialTheme(),
    lang: currentLang(),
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
  };
}

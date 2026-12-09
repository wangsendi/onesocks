// Minimal i18n layer: two dictionaries with the zh-CN copy as the source of
// truth and an en-US mirror. No runtime dependency; `t()` resolves against the
// module-level language, which the store keeps in sync with its own state so
// non-component modules (store, api, probes, utils) can translate too.
//
// The dictionaries are split by UI area in this directory (common, nodes,
// subscriptions, modals, notices) and merged into the single typed record here.

import { commonZh, commonEn } from "./common";
import { modalsZh, modalsEn } from "./modals";
import { nodesZh, nodesEn } from "./nodes";
import { noticesZh, noticesEn } from "./notices";
import { subscriptionsZh, subscriptionsEn } from "./subscriptions";

export type Lang = "zh" | "en";

const zh = { ...commonZh, ...nodesZh, ...subscriptionsZh, ...modalsZh, ...noticesZh };

export type MsgKey = keyof typeof zh;

type Dict = Record<MsgKey, string>;

const en: Dict = { ...commonEn, ...nodesEn, ...subscriptionsEn, ...modalsEn, ...noticesEn };

const dictionaries: Record<Lang, Dict> = { zh, en };

const langKey = "onesocks.lang";

// Initial language: the saved preference wins, otherwise the browser locale.
function detectLang(): Lang {
  try {
    const saved = localStorage.getItem(langKey);
    if (saved === "zh" || saved === "en") return saved;
  } catch {
    /* Fall back to the browser locale below. */
  }
  return navigator.language.toLowerCase().startsWith("zh") ? "zh" : "en";
}

let current: Lang = detectLang();

export function currentLang(): Lang {
  return current;
}

// The store calls this whenever its language state changes, so `t()` stays in
// sync without importing the store (which would create an import cycle).
export function applyLang(lang: Lang): void {
  current = lang;
  try {
    localStorage.setItem(langKey, lang);
  } catch {
    /* The choice still applies for this session. */
  }
}

export function t(key: MsgKey, params?: Record<string, string | number>): string {
  const template = dictionaries[current][key];
  if (!params) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) => (name in params ? String(params[name]) : match));
}

export function intlLocale(): string {
  return current === "en" ? "en-US" : "zh-CN";
}

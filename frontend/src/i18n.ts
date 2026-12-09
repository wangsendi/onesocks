// Compatibility shim: the i18n layer now lives in the ./i18n/ directory (area
// dictionaries merged by i18n/index.ts). Everything is re-exported unchanged,
// so existing `from "./i18n"` imports keep working.
// Note: "./i18n" would resolve back to this file, hence the explicit "/index".
export * from "./i18n/index";

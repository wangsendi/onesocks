// Compatibility shim: the store now lives in the ./store/ directory (one
// combined zustand store assembled from slice files). Everything is re-exported
// unchanged, so existing `from "./store"` imports keep working.
// Note: "./store" would resolve back to this file, hence the explicit "/index".
export * from "./store/index";

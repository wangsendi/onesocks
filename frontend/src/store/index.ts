// Combined store: a single zustand store assembled from the slice files in
// this directory. Components keep importing { useStore } from "../store" (the
// src/store.ts shim re-exports this module), so nothing outside changes.
// Slices never import each other; cross-slice reads and calls go through the
// combined get().

import { create } from "zustand";
import { setUnauthorizedHandler } from "../api";
import { createDataSlice } from "./dataSlice";
import { createDialogSlice } from "./dialogSlice";
import { createFilterSlice } from "./filterSlice";
import { createProbeSlice } from "./probesSlice";
import { createSelectionSlice } from "./selectionSlice";
import { createSessionSlice } from "./sessionSlice";
import type { StoreState } from "./types";

export const useStore = create<StoreState>((set, get) => ({
  ...createSessionSlice(set, get),
  ...createDataSlice(set, get),
  ...createProbeSlice(set, get),
  ...createSelectionSlice(set, get),
  ...createDialogSlice(set, get),
  ...createFilterSlice(set, get),
}));

setUnauthorizedHandler((message) => useStore.getState().showLogin(message));

export * from "./types";
export { probeControllers } from "./probesSlice";

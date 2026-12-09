// Filter slice: the node filters, page switching and node-table pagination.
// Filters and pagination reset each other (a new filter value restarts at
// page 1), so they live in one slice. `get` is unused here but stays in the
// uniform slice-creator signature.

import { emptyFilters } from "./types";
import type { FilterState, SliceGet, SliceSet } from "./types";

export function createFilterSlice(set: SliceSet, _get: SliceGet): FilterState {
  return {
    page: "nodes",
    nodePage: 1,
    pageSize: 20,
    filters: emptyFilters(),
    filtersOpen: false,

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
  };
}

// Probes slice: batch latency/IP check bookkeeping (progress line, active
// batch job) and the abort-controller registry the probe runner shares. `set`
// is unused here but stays in the uniform slice-creator signature.

import type { ProbeState, SliceGet, SliceSet } from "./types";

export const probeControllers = new Map<string, AbortController>();

export function createProbeSlice(_set: SliceSet, get: SliceGet): ProbeState {
  return {
    probes: {},
    batch: null,
    probeProgress: "",

    stopProbes() {
      const batch = get().batch;
      if (batch) batch.stopped = true;
      for (const controller of probeControllers.values()) controller.abort();
    },
  };
}

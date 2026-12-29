/** Build-time configuration. All optional; empty means "feature off". */
export const config = {
  beaconToken: (import.meta.env.VITE_CF_BEACON_TOKEN ?? '').trim(),
  sourceUrl: (import.meta.env.VITE_SOURCE_URL ?? '').trim(),
};

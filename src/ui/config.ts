/** Build-time configuration. All optional; empty means "feature off". */
export const config = {
  beaconToken: (import.meta.env.VITE_CF_BEACON_TOKEN ?? '').trim(),
  turnstileSiteKey: (import.meta.env.VITE_TURNSTILE_SITE_KEY ?? '').trim(),
  eventsEnabled: (import.meta.env.VITE_ENABLE_EVENTS ?? '').trim() === 'true',
  sourceUrl: (import.meta.env.VITE_SOURCE_URL ?? '').trim(),
};

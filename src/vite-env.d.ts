/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_CF_BEACON_TOKEN?: string;
  readonly VITE_TURNSTILE_SITE_KEY?: string;
  readonly VITE_ENABLE_EVENTS?: string;
  readonly VITE_SITE_URL?: string;
  readonly VITE_SOURCE_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}

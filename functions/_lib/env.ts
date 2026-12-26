/** Bindings and variables. Every one is optional: the checker works with none. */
export interface RateLimitBinding {
  limit(opts: { key: string }): Promise<{ success: boolean }>;
}

export interface AiBinding {
  run(model: string, input: Record<string, unknown>): Promise<unknown>;
}

export interface Env {
  /** Workers AI, for "Explain in more detail". */
  AI?: AiBinding;
  /** Workers Analytics Engine dataset for allowlisted events. */
  ANALYTICS?: AnalyticsEngineDataset;
  /** Workers rate-limiting binding (Workers deploys; not available to Pages Functions today). */
  RATE_LIMITER?: RateLimitBinding;
  /** KV namespace used as a rate-limit store. */
  RL_KV?: KVNamespace;
  /** Secret mixed into IP hashes so they cannot be reversed. */
  RL_SALT?: string;
  TURNSTILE_SECRET_KEY?: string;
  AI_MODEL?: string;
}

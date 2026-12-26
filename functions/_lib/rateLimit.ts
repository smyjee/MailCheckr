/**
 * Per-client rate limiting with three layers, best first:
 *  1. The Workers rate-limiting binding (RATE_LIMITER), if bound.
 *  2. KV (RL_KV): fixed one-minute window, 60-second TTL.
 *  3. In-memory, per isolate: best effort only, always on.
 *
 * The recommended primary control for a Pages deploy is a Cloudflare WAF
 * rate-limiting rule on /api/* (see README). These layers are defense in depth.
 *
 * Privacy: clients are keyed by a truncated SHA-256 of (salt + IP). Raw IPs
 * are never stored, and nothing about the domain being checked is part of the key.
 */
import type { Env } from './env';

export interface LimitRule {
  /** Separates counters per endpoint, e.g. "check". */
  bucket: string;
  /** Requests allowed per minute. */
  perMinute: number;
}

const memory = new Map<string, { count: number; resetAt: number }>();
const MEMORY_MAX_KEYS = 5000;

export async function clientKey(request: Request, salt = ''): Promise<string> {
  const ip = request.headers.get('cf-connecting-ip') ?? 'unknown';
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${salt}|${ip}`));
  return [...new Uint8Array(bytes).slice(0, 12)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function memoryLimit(key: string, perMinute: number, now: number): boolean {
  const entry = memory.get(key);
  if (!entry || entry.resetAt <= now) {
    if (memory.size >= MEMORY_MAX_KEYS) {
      for (const [k, v] of memory) if (v.resetAt <= now) memory.delete(k);
      if (memory.size >= MEMORY_MAX_KEYS) memory.clear();
    }
    memory.set(key, { count: 1, resetAt: now + 60_000 });
    return true;
  }
  entry.count++;
  return entry.count <= perMinute;
}

/** Returns true if the request is allowed. */
export async function rateLimit(request: Request, env: Env, rule: LimitRule, now = Date.now()): Promise<boolean> {
  const key = `${rule.bucket}:${await clientKey(request, env.RL_SALT)}`;
  if (!memoryLimit(key, rule.perMinute, now)) return false;
  try {
    if (env.RATE_LIMITER) {
      return (await env.RATE_LIMITER.limit({ key })).success;
    }
    if (env.RL_KV) {
      const window = Math.floor(now / 60_000);
      const kvKey = `rl:${key}:${window}`;
      const count = Number((await env.RL_KV.get(kvKey)) ?? '0');
      if (count >= rule.perMinute) return false;
      await env.RL_KV.put(kvKey, String(count + 1), { expirationTtl: 60 });
    }
  } catch {
    // A limiter outage should not take the tool down; the memory layer still applies.
  }
  return true;
}

/** For tests. */
export function resetMemoryLimiter(): void {
  memory.clear();
}

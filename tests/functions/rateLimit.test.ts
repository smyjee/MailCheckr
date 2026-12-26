import { beforeEach, describe, expect, it, vi } from 'vitest';
import { clientKey, rateLimit, resetMemoryLimiter } from '../../functions/_lib/rateLimit';

const req = (ip: string) => new Request('https://mailcheckr.test/api/check', { headers: { 'cf-connecting-ip': ip } });

beforeEach(() => resetMemoryLimiter());

describe('rateLimit', () => {
  it('keys clients by a salted hash, never the raw IP', async () => {
    const k = await clientKey(req('203.0.113.9'), 'salt');
    expect(k).toMatch(/^[0-9a-f]{24}$/);
    expect(k).not.toContain('203');
    expect(await clientKey(req('203.0.113.9'), 'other')).not.toBe(k);
  });

  it('uses the rate-limit binding when present', async () => {
    const limit = vi.fn(async () => ({ success: false }));
    expect(await rateLimit(req('203.0.113.1'), { RATE_LIMITER: { limit } }, { bucket: 'b', perMinute: 5 })).toBe(false);
    expect(limit).toHaveBeenCalledOnce();
    const calls = limit.mock.calls as unknown as Array<[{ key: string }]>;
    expect(calls[0]![0].key).not.toContain('203.0.113.1');
  });

  it('falls back to KV with a 60-second TTL', async () => {
    const store = new Map<string, string>();
    const put = vi.fn(async (k: string, v: string) => void store.set(k, v));
    const kv = { get: async (k: string) => store.get(k) ?? null, put } as unknown as KVNamespace;
    const env = { RL_KV: kv, RL_SALT: 's' };
    const now = 1_700_000_000_000;
    resetMemoryLimiter();
    for (let i = 0; i < 2; i++) expect(await rateLimit(req('203.0.113.2'), env, { bucket: 'b', perMinute: 2 }, now)).toBe(true);
    resetMemoryLimiter(); // simulate a different isolate
    expect(await rateLimit(req('203.0.113.2'), env, { bucket: 'b', perMinute: 2 }, now)).toBe(false);
    expect(put).toHaveBeenCalledWith(expect.any(String), '1', { expirationTtl: 60 });
    for (const key of store.keys()) expect(key).not.toContain('203.0.113.2');
  });

  it('still limits in memory with no bindings, and resets after a minute', async () => {
    const now = 1_700_000_000_000;
    for (let i = 0; i < 3; i++) expect(await rateLimit(req('203.0.113.3'), {}, { bucket: 'b', perMinute: 3 }, now)).toBe(true);
    expect(await rateLimit(req('203.0.113.3'), {}, { bucket: 'b', perMinute: 3 }, now)).toBe(false);
    expect(await rateLimit(req('203.0.113.3'), {}, { bucket: 'b', perMinute: 3 }, now + 61_000)).toBe(true);
  });

  it('fails open on limiter outages (memory layer still applies)', async () => {
    const limit = async () => {
      throw new Error('down');
    };
    expect(await rateLimit(req('203.0.113.4'), { RATE_LIMITER: { limit } }, { bucket: 'b', perMinute: 5 })).toBe(true);
  });
});

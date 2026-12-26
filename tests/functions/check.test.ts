import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { CHECKS_PER_MINUTE, onRequest, onRequestGet } from '../../functions/api/check';
import { resetMemoryLimiter } from '../../functions/_lib/rateLimit';
import { DOH_ENDPOINT } from '../../src/dns/doh';
import { fixtureFetch, loadFixture } from '../helpers/fixtureFetch';
import { call, freshIp } from './ctx';

const get = (qs: string, ip = freshIp()) => new Request(`https://mailcheckr.test/api/check?${qs}`, { headers: { 'cf-connecting-ip': ip } });

let urls: string[];
beforeEach(() => {
  resetMemoryLimiter();
  const ff = fixtureFetch(loadFixture('good'), loadFixture('weak'));
  urls = ff.urls;
  vi.stubGlobal('fetch', ff.fetch);
});
afterEach(() => vi.unstubAllGlobals());

describe('GET /api/check', () => {
  it('returns a scored report with no-store', async () => {
    const res = await call(onRequestGet, get('domain=fixture-good.com'));
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const body = (await res.json()) as { domain: string; grade: string; score: number };
    expect(body).toMatchObject({ domain: 'fixture-good.com', grade: 'A', score: 100 });
  });

  it('rejects invalid, internal and IP inputs before any lookup (SSRF)', async () => {
    for (const q of ['domain=', 'domain=localhost', 'domain=127.0.0.1', 'domain=0x7f.1', 'domain=db.internal', 'domain=%5B%3A%3A1%5D', 'domain=a.local', 'domain=example.com:443', 'selector=s1']) {
      const res = await call(onRequestGet, get(q));
      expect(res.status, q).toBe(400);
    }
    expect(await (await call(onRequestGet, get('domain=fixture-good.com&selector=../../x'))).json()).toMatchObject({ error: { code: 'invalid_selector' } });
    expect(urls).toHaveLength(0);
  });

  it('only contacts the fixed DoH endpoint', async () => {
    await call(onRequestGet, get('domain=fixture-weak.com&selector=custom'));
    expect(urls.length).toBeGreaterThan(0);
    expect(urls.length).toBeLessThanOrEqual(50);
    for (const u of urls) expect(u.startsWith(`${DOH_ENDPOINT}?`)).toBe(true);
  });

  it('returns 404 for a domain that does not exist', async () => {
    expect((await call(onRequestGet, get('domain=nothing-here-fixture.com'))).status).toBe(404);
  });

  it('rate-limits per client', async () => {
    const ip = freshIp();
    for (let i = 0; i < CHECKS_PER_MINUTE; i++) expect((await call(onRequestGet, get('domain=fixture-good.com', ip))).status).toBe(200);
    const res = await call(onRequestGet, get('domain=fixture-good.com', ip));
    expect(res.status).toBe(429);
    expect(res.headers.get('retry-after')).toBe('60');
    expect((await call(onRequestGet, get('domain=fixture-good.com'))).status).toBe(200);
  });

  it('degrades to an incomplete report, without logging, when DNS fails', async () => {
    vi.stubGlobal('fetch', () => {
      throw new Error('boom fixture-good.com');
    });
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const res = await call(onRequestGet, get('domain=fixture-good.com'));
    expect(res.status).toBe(200);
    const body = (await res.json()) as { meta: { incomplete: boolean } };
    expect(body.meta.incomplete).toBe(true);
    expect(JSON.stringify(body)).not.toContain('boom');
    expect(spy).not.toHaveBeenCalled();
  });

  it('refuses other methods', async () => {
    expect((await call(onRequest, new Request('https://mailcheckr.test/api/check', { method: 'POST' }))).status).toBe(405);
  });
});

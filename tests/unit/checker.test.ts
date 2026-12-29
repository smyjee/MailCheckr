import { afterEach, describe, expect, it, vi } from 'vitest';
import { CheckError, checkDomain } from '../../src/ui/checker';
import { DOH_ENDPOINT } from '../../src/dns/doh';
import { fixtureFetch, loadFixture } from '../helpers/fixtureFetch';

afterEach(() => vi.restoreAllMocks());

describe('checkDomain (browser checker)', () => {
  it('runs the whole check against DoH and returns a report', async () => {
    const ff = fixtureFetch(loadFixture('good'));
    const report = await checkDomain('fixture-good.com', undefined, ff.fetch);
    expect(report).toMatchObject({ domain: 'fixture-good.com', grade: 'A', score: 100 });
    expect(ff.urls.length).toBeGreaterThan(0);
    expect(ff.urls.length).toBeLessThanOrEqual(50);
    for (const u of ff.urls) expect(u.startsWith(`${DOH_ENDPOINT}?`)).toBe(true);
  });

  it('passes a user selector through', async () => {
    const report = await checkDomain('fixture-edge.com', 'custom2026', fixtureFetch(loadFixture('edge')).fetch);
    expect(report.details.dkim.keys.map((k) => k.selector)).toContain('custom2026');
  });

  it('reports a domain that does not exist', async () => {
    await expect(checkDomain('missing-fixture.com', undefined, fixtureFetch().fetch)).rejects.toMatchObject({ code: 'not_found' });
  });

  it('reports when Cloudflare DNS cannot be reached at all, instead of grading F', async () => {
    const blocked = (async () => {
      throw new TypeError('Failed to fetch');
    }) as typeof fetch;
    const err = await checkDomain('fixture-good.com', undefined, blocked).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(CheckError);
    expect((err as CheckError).code).toBe('unreachable');
  });

  it('never logs the domain', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => {}));
    await checkDomain('fixture-weak.com', undefined, fixtureFetch(loadFixture('weak')).fetch);
    for (const s of spies) expect(s).not.toHaveBeenCalled();
  });
});

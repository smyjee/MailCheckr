import { describe, expect, it } from 'vitest';
import { DOH_ENDPOINT, createDohResolver, parseTxtData } from '../../src/dns/doh';
import { fixtureFetch, loadFixture } from '../helpers/fixtureFetch';

describe('parseTxtData', () => {
  it('unquotes and joins multi-string TXT data', () => {
    expect(parseTxtData('"v=spf1 -all"')).toBe('v=spf1 -all');
    expect(parseTxtData('"v=DKIM1; p=AAAA" "BBBB"')).toBe('v=DKIM1; p=AAAABBBB');
  });
  it('handles escapes', () => {
    expect(parseTxtData('"say \\"hi\\" \\\\ ok"')).toBe('say "hi" \\ ok');
    expect(parseTxtData('"a\\059b"')).toBe('a;b');
  });
  it('passes through unquoted data', () => {
    expect(parseTxtData('plain')).toBe('plain');
  });
});

describe('createDohResolver', () => {
  it('only ever calls the fixed Cloudflare DoH endpoint, with the name as a query parameter', async () => {
    const ff = fixtureFetch(loadFixture('good'));
    const r = createDohResolver({ fetch: ff.fetch });
    await r.query('fixture-good.com', 'TXT');
    await r.query('_dmarc.fixture-good.com', 'TXT');
    expect(ff.urls).toHaveLength(2);
    for (const u of ff.urls) {
      const url = new URL(u);
      expect(url.origin + url.pathname).toBe(DOH_ENDPOINT);
      expect([...url.searchParams.keys()].sort()).toEqual(['do', 'name', 'type']);
    }
  });

  it('parses answers, filters CNAME chain entries and reports the AD flag', async () => {
    const r = createDohResolver({ fetch: fixtureFetch(loadFixture('weak'), loadFixture('good')).fetch });
    const dk = await r.query('selector1._domainkey.fixture-weak.com', 'TXT');
    expect(dk.status).toBe('ok');
    expect(dk.records).toHaveLength(1);
    expect(dk.records[0]).toMatch(/^v=DKIM1; k=rsa; p=MIGf/);
    expect(dk.ad).toBe(false);
    const good = await r.query('fixture-good.com', 'MX');
    expect(good.ad).toBe(true);
    expect(good.records).toContain('1 aspmx.l.google.com.');
  });

  it('maps NXDOMAIN, NODATA and SERVFAIL', async () => {
    const stub = fixtureFetch({
      'TXT servfail.fixture.com': { Status: 2 },
      'TXT empty.fixture.com': { Status: 0, Answer: [] },
    });
    const r = createDohResolver({ fetch: stub.fetch });
    expect((await r.query('missing.fixture.com', 'TXT')).status).toBe('nxdomain');
    expect((await r.query('empty.fixture.com', 'TXT')).status).toBe('nodata');
    expect((await r.query('servfail.fixture.com', 'TXT')).status).toBe('servfail');
  });

  it('memoizes identical questions without spending budget', async () => {
    const ff = fixtureFetch(loadFixture('good'));
    const r = createDohResolver({ fetch: ff.fetch });
    await Promise.all([r.query('fixture-good.com', 'TXT'), r.query('FIXTURE-GOOD.COM.', 'TXT')]);
    expect(ff.urls).toHaveLength(1);
    expect(r.used).toBe(1);
  });

  it('enforces the per-request query budget', async () => {
    const ff = fixtureFetch();
    const r = createDohResolver({ fetch: ff.fetch, maxQueries: 3 });
    const results = await Promise.all(['a', 'b', 'c', 'd', 'e'].map((l) => r.query(`${l}.fixture.com`, 'TXT')));
    expect(ff.urls).toHaveLength(3);
    expect(results.filter((x) => x.status === 'budget')).toHaveLength(2);
  });

  it('refuses to send malformed names upstream', async () => {
    const ff = fixtureFetch();
    const r = createDohResolver({ fetch: ff.fetch });
    for (const bad of ['<img src=x>.com', 'a b.com', '%{i}.ip.fixture.com', 'localhost', 'x'.repeat(300) + '.com', 'http://x.com']) {
      expect((await r.query(bad, 'TXT')).status).toBe('error');
    }
    expect(ff.urls).toHaveLength(0);
  });

  it('times out slow upstream calls', async () => {
    const hang = ((_: unknown, init?: RequestInit) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(init.signal?.reason));
      })) as typeof fetch;
    const r = createDohResolver({ fetch: hang, timeoutMs: 20 });
    expect((await r.query('slow.fixture.com', 'TXT')).status).toBe('timeout');
  });

  it('limits concurrency', async () => {
    let inFlight = 0;
    let peak = 0;
    const slow = (async () => {
      inFlight++;
      peak = Math.max(peak, inFlight);
      await new Promise((res) => setTimeout(res, 5));
      inFlight--;
      return new Response('{"Status":3}');
    }) as typeof fetch;
    const r = createDohResolver({ fetch: slow, concurrency: 2 });
    await Promise.all(Array.from({ length: 8 }, (_, i) => r.query(`n${i}.fixture.com`, 'TXT')));
    expect(peak).toBe(2);
  });

  it('treats non-200, invalid JSON and oversized bodies as errors', async () => {
    const make = (body: string, status = 200) => (async () => new Response(body, { status })) as typeof fetch;
    expect((await createDohResolver({ fetch: make('{}', 500) }).query('x.fixture.com', 'TXT')).status).toBe('error');
    expect((await createDohResolver({ fetch: make('not json') }).query('x.fixture.com', 'TXT')).status).toBe('error');
    expect((await createDohResolver({ fetch: make(' '.repeat(70_000)) }).query('x.fixture.com', 'TXT')).status).toBe('error');
  });
});

describe('redirect handling', () => {
  it('never follows redirects from the upstream', async () => {
    const seen: RequestInit[] = [];
    const redirecting = (async (_: unknown, init?: RequestInit) => {
      seen.push(init ?? {});
      return new Response(null, { status: 302, headers: { location: 'http://169.254.169.254/' } });
    }) as typeof fetch;
    const r = createDohResolver({ fetch: redirecting });
    expect((await r.query('x.fixture.com', 'TXT')).status).toBe('error');
    expect(seen[0]?.redirect).toBe('manual');
  });
});

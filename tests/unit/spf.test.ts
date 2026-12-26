import { describe, expect, it } from 'vitest';
import { SPF_MAX_FETCHES, evaluateSpf, isSpfRecord, parseSpf, withAll, withoutTerms } from '../../src/core/spf';
import { createDohResolver } from '../../src/dns/doh';
import { fixtureFetch, loadFixture } from '../helpers/fixtureFetch';

const resolverFor = (...names: string[]) => {
  const ff = fixtureFetch(...names.map(loadFixture));
  return { resolver: createDohResolver({ fetch: ff.fetch }), urls: ff.urls };
};

async function evalFixture(fixture: string, domain: string) {
  const { resolver, urls } = resolverFor(fixture);
  const root = await resolver.query(domain, 'TXT');
  return { ev: await evaluateSpf(domain, root.records, resolver), urls };
}

describe('parseSpf', () => {
  it('recognizes SPF records', () => {
    expect(isSpfRecord('v=spf1 -all')).toBe(true);
    expect(isSpfRecord('V=SPF1 mx ~all')).toBe(true);
    expect(isSpfRecord('v=spf10 -all')).toBe(false);
    expect(isSpfRecord('google-site-verification=abc')).toBe(false);
  });

  it('parses qualifiers and the all mechanism', () => {
    expect(parseSpf('v=spf1 -all').all).toBe('-');
    expect(parseSpf('v=spf1 mx ~all').all).toBe('~');
    expect(parseSpf('v=spf1 ?all').all).toBe('?');
    expect(parseSpf('v=spf1 all').all).toBe('+');
    expect(parseSpf('v=spf1 +all').all).toBe('+');
    expect(parseSpf('v=spf1 mx').all).toBeUndefined();
  });

  it('parses mechanisms, CIDRs and modifiers', () => {
    const p = parseSpf('v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a:mail.fixture.com/28 mx//64 include:_spf.fixture.com redirect=_spf2.fixture.com exp=explain.fixture.com');
    expect(p.errors).toEqual([]);
    expect(p.mechanisms.map((m) => m.kind)).toEqual(['ip4', 'ip6', 'a', 'mx', 'include']);
    expect(p.mechanisms[1]?.value).toBe('2001:db8::/32');
    expect(p.redirect).toBe('_spf2.fixture.com');
  });

  it('flags ptr, macros and syntax errors', () => {
    expect(parseSpf('v=spf1 ptr -all').usesPtr).toBe(true);
    expect(parseSpf('v=spf1 exists:%{i}.ip.fixture.com -all').usesMacros).toBe(true);
    expect(parseSpf('v=spf1 ip4:999.1.1.1 -all').errors).toHaveLength(1);
    expect(parseSpf('v=spf1 include: -all').errors).toHaveLength(1);
    expect(parseSpf('v=spf1 includes:x.com -all').errors).toHaveLength(1);
    expect(parseSpf('v=spf1 all:foo').errors).toHaveLength(1);
    expect(parseSpf('v=spf1 include:<img src=x> -all').errors.length).toBeGreaterThan(0);
    expect(parseSpf('v=spf1 redirect=a.fixture.com redirect=b.fixture.com').errors).toHaveLength(1);
  });

  it('builds fixed records', () => {
    const p = parseSpf('v=spf1 include:_spf.fixture.com ptr ~all');
    expect(withAll(p, '-')).toBe('v=spf1 include:_spf.fixture.com ptr -all');
    expect(withAll(parseSpf('v=spf1 mx'), '~')).toBe('v=spf1 mx ~all');
    expect(withoutTerms(p, (t) => 'kind' in t && t.kind === 'ptr')).toBe('v=spf1 include:_spf.fixture.com ~all');
  });
});

describe('evaluateSpf', () => {
  it('counts recursive include lookups for a well-configured domain', async () => {
    const { ev } = await evalFixture('good', 'fixture-good.com');
    expect(ev.status).toBe('ok');
    expect(ev.effectiveAll).toBe('-');
    // include:_spf.google.com + 3 netblocks includes
    expect(ev.lookups).toBe(4);
    expect(ev.voidLookups).toBe(0);
    expect(ev.tree?.children[0]?.children).toHaveLength(3);
  });

  it('reports ptr and soft fail', async () => {
    const { ev } = await evalFixture('weak', 'fixture-weak.com');
    expect(ev.status).toBe('ok');
    expect(ev.effectiveAll).toBe('~');
    expect(ev.usesPtr).toBe(true);
    // include + ptr + nested include
    expect(ev.lookups).toBe(3);
  });

  it('treats multiple SPF records as an error', async () => {
    const { ev } = await evalFixture('bad', 'fixture-bad.com');
    expect(ev.status).toBe('multiple');
    expect(ev.records).toHaveLength(2);
    expect(ev.effectiveAll).toBe('+');
  });

  it('detects more than 10 lookups and more than 2 void lookups, and stops resolving', async () => {
    const { ev, urls } = await evalFixture('toomany', 'fixture-toomany.com');
    expect(ev.status).toBe('permerror');
    expect(ev.lookups).toBeGreaterThan(10);
    expect(ev.voidLookups).toBe(3);
    expect(ev.voidDomains).toContain('gone1.fixture-toomany.com');
    expect(ev.usesMacros).toBe(true);
    expect(ev.errors.some((e) => e.includes('limit is 10'))).toBe(true);
    expect(ev.errors.some((e) => e.includes('do not exist'))).toBe(true);
    // Bounded: root query + at most SPF_MAX_FETCHES include fetches
    expect(urls.length).toBeLessThanOrEqual(1 + SPF_MAX_FETCHES);
  });

  it('detects include loops and follows redirect for the effective policy', async () => {
    const { ev } = await evalFixture('edge', 'fixture-edge.com');
    expect(ev.errors.some((e) => e.includes('loop'))).toBe(true);
    expect(ev.status).toBe('permerror');
    expect(ev.effectiveAll).toBe('-'); // from redirect=_spf.fixture-edge.com
  });

  it('returns none when there is no SPF record', async () => {
    const { resolver } = resolverFor('good');
    const ev = await evaluateSpf('fixture-nospf.com', ['some-verification=1'], resolver);
    expect(ev.status).toBe('none');
  });

  it('caps nesting depth', async () => {
    const chain: Record<string, unknown> = {};
    for (let i = 0; i < 15; i++) {
      chain[`TXT d${i}.fixture-deep.com`] = { Status: 0, Answer: [{ type: 16, data: `"v=spf1 include:d${i + 1}.fixture-deep.com -all"` }] };
    }
    const ff = fixtureFetch(chain);
    const resolver = createDohResolver({ fetch: ff.fetch });
    const ev = await evaluateSpf('d0.fixture-deep.com', ['v=spf1 include:d1.fixture-deep.com -all'], resolver);
    expect(ev.status).toBe('permerror');
    expect(ff.urls.length).toBeLessThanOrEqual(10);
  });

  it('degrades gracefully when the query budget runs out', async () => {
    const ff = fixtureFetch(loadFixture('good'));
    const resolver = createDohResolver({ fetch: ff.fetch, maxQueries: 2 });
    const root = await resolver.query('fixture-good.com', 'TXT');
    const ev = await evaluateSpf('fixture-good.com', root.records, resolver);
    expect(ev.truncated).toBe(true);
    expect(ev.status).toBe('temperror');
    expect(ff.urls).toHaveLength(2);
  });
});

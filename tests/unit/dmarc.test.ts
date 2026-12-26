import { describe, expect, it } from 'vitest';
import { evaluateDmarc, isDmarcRecord, parseDmarc, policyRank, withDmarcTags } from '../../src/core/dmarc';
import { loadFixture } from '../helpers/fixtureFetch';
import { parseTxtData } from '../../src/dns/doh';

const fixtureTxt = (fixture: string, name: string): string[] => {
  const f = loadFixture(fixture)[`TXT ${name}`] as { Answer?: Array<{ data: string }> } | undefined;
  return (f?.Answer ?? []).map((a) => parseTxtData(a.data));
};

describe('parseDmarc', () => {
  it('recognizes DMARC records', () => {
    expect(isDmarcRecord('v=DMARC1; p=none')).toBe(true);
    expect(isDmarcRecord('v = DMARC1 ;p=none')).toBe(true);
    expect(isDmarcRecord('v=spf1 -all')).toBe(false);
  });

  it('parses all the tags we score', () => {
    const p = parseDmarc(fixtureTxt('good', '_dmarc.fixture-good.com')[0] as string);
    expect(p.errors).toEqual([]);
    expect(p).toMatchObject({ p: 'reject', sp: 'reject', pct: 100, adkim: 's', aspf: 's' });
    expect(p.rua).toEqual(['mailto:dmarc-reports@fixture-good.com']);
  });

  it('applies defaults', () => {
    const p = parseDmarc('v=DMARC1; p=none');
    expect(p).toMatchObject({ p: 'none', pct: 100, adkim: 'r', aspf: 'r', rua: [] });
    expect(p.sp).toBeUndefined();
  });

  it('treats a missing p with rua as p=none, and missing both as an error', () => {
    expect(parseDmarc('v=DMARC1; rua=mailto:a@fixture.com').p).toBe('none');
    expect(parseDmarc('v=DMARC1; adkim=s').errors).toContain('The record has no p= tag, which is required.');
  });

  it('rejects invalid values', () => {
    const p = parseDmarc('v=DMARC1; p=block; pct=150; adkim=x; rua=dmarc@fixture.com');
    expect(p.errors).toHaveLength(4);
  });

  it('warns about unknown and duplicate tags', () => {
    const p = parseDmarc('v=DMARC1; p=none; p=reject; foo=bar');
    expect(p.p).toBe('none');
    expect(p.warnings).toHaveLength(2);
  });

  it('accepts size-limited rua and several addresses', () => {
    expect(parseDmarc('v=DMARC1; p=none; rua=mailto:a@fixture.com!10m, mailto:b@reports.fixture.net').rua).toHaveLength(2);
  });
});

describe('evaluateDmarc', () => {
  it('reports the rollout stage', () => {
    expect(evaluateDmarc(fixtureTxt('weak', '_dmarc.fixture-weak.com')).stage).toBe('none');
    expect(evaluateDmarc(fixtureTxt('toomany', '_dmarc.fixture-toomany.com'))).toMatchObject({ status: 'ok', stage: 'quarantine' });
    expect(evaluateDmarc(fixtureTxt('good', '_dmarc.fixture-good.com')).stage).toBe('reject');
  });

  it('reports a missing record', () => {
    expect(evaluateDmarc([], 'nxdomain')).toMatchObject({ status: 'none', stage: 'missing' });
    expect(evaluateDmarc(['some-other=txt'])).toMatchObject({ status: 'none' });
  });

  it('treats more than one record as no policy', () => {
    const ev = evaluateDmarc(fixtureTxt('edge', '_dmarc.fixture-edge.com'));
    expect(ev).toMatchObject({ status: 'multiple', stage: 'missing' });
    expect(ev.records).toHaveLength(2);
  });

  it('treats lookup failures as temporary', () => {
    expect(evaluateDmarc([], 'error').status).toBe('temperror');
  });

  it('flags a hostile rua as invalid rather than passing it through', () => {
    const ev = evaluateDmarc(fixtureTxt('hostile', '_dmarc.fixture-hostile.com'));
    expect(ev.status).toBe('invalid');
    expect(ev.parsed?.rua).toEqual([]);
  });
});

describe('helpers', () => {
  it('ranks policies', () => {
    expect(policyRank('reject')).toBeGreaterThan(policyRank('quarantine'));
    expect(policyRank('quarantine')).toBeGreaterThan(policyRank('none'));
    expect(policyRank(undefined)).toBe(-1);
  });

  it('rebuilds records, keeping other tags', () => {
    const p = parseDmarc('v=DMARC1; rua=mailto:d@fixture.com; p=none; fo=1');
    expect(withDmarcTags(p, { p: 'quarantine' })).toBe('v=DMARC1; p=quarantine; rua=mailto:d@fixture.com; fo=1');
    expect(withDmarcTags(p, { pct: null, sp: 'reject' })).toBe('v=DMARC1; p=none; rua=mailto:d@fixture.com; fo=1; sp=reject');
    expect(withDmarcTags(undefined, { p: 'none', rua: 'mailto:x@fixture.com' })).toBe('v=DMARC1; p=none; rua=mailto:x@fixture.com');
  });
});

import { afterEach, describe, expect, it, vi } from 'vitest';
import { DOH_ENDPOINT } from '../../src/dns/doh';
import { checkFixture } from '../helpers/run';

const ids = (r: { findings: Array<{ id: string }> }) => r.findings.map((f) => f.id);
const find = (r: { findings: Array<{ id: string }> }, id: string) => {
  const f = (r.findings as Array<{ id: string; record?: { host: string; fqdn: string; type: string; value: string } }>).find((x) => x.id === id);
  if (!f) throw new Error(`no finding ${id} in ${ids(r).join(', ')}`);
  return f;
};

describe('findings and fixes', () => {
  it('sorts problems first and good news last', async () => {
    const { report } = await checkFixture('weak', 'fixture-weak.com');
    const order = { bad: 0, warn: 1, info: 2, good: 3 } as const;
    const sev = report.findings.map((f) => order[f.severity]);
    expect(sev).toEqual([...sev].sort((a, b) => a - b));
  });

  it('gives a copy-paste DMARC rollout step, keeping existing tags', async () => {
    const { report } = await checkFixture('weak', 'fixture-weak.com');
    const f = find(report, 'dmarc-monitor-only');
    expect(f.record).toEqual(expect.objectContaining({ host: '_dmarc', fqdn: '_dmarc.fixture-weak.com', type: 'TXT', value: 'v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@fixture-weak.com' }));
  });

  it('gives one combined SPF fix (no ptr, -all) on every SPF finding', async () => {
    const { report } = await checkFixture('weak', 'fixture-weak.com');
    const expected = 'v=spf1 include:spf.protection.outlook.com -all';
    expect(find(report, 'spf-ptr').record?.value).toBe(expected);
    // Shown once; the later finding points back to it
    expect(find(report, 'spf-softfail').record).toBeUndefined();
    expect((find(report, 'spf-softfail') as { fix?: string }).fix).toMatch(/SPF finding above/);
  });

  it('merges multiple SPF records into one without +all', async () => {
    const { report } = await checkFixture('bad', 'fixture-bad.com');
    expect(find(report, 'spf-multiple').record?.value).toBe('v=spf1 a mx include:sendgrid.net -all');
    expect(ids(report)).toContain('spf-plus-all');
    expect(find(report, 'dmarc-missing').record?.value).toBe('v=DMARC1; p=none; rua=mailto:dmarc-reports@fixture-bad.com');
  });

  it('removes void includes in the SPF fix and never praises a broken record', async () => {
    const { report } = await checkFixture('toomany', 'fixture-toomany.com');
    expect(ids(report)).toEqual(expect.arrayContaining(['spf-too-many-lookups', 'spf-void', 'dkim-weak-s1', 'dmarc-quarantine']));
    expect(ids(report)).not.toContain('spf-strict');
    expect(ids(report)).not.toContain('spf-weak-all');
    expect(find(report, 'spf-void').record?.value).not.toMatch(/gone\d/);
    expect(find(report, 'dmarc-quarantine').record?.value).toBe('v=DMARC1; p=reject; rua=mailto:d@fixture-toomany.com');
  });

  it('recommends the three-record lockdown recipe for non-sending domains', async () => {
    const { report } = await checkFixture('parked', 'fixture-parked.com');
    expect(ids(report)).toEqual(expect.arrayContaining(['mx-null', 'spf-strict', 'dmarc-reject', 'dkim-not-needed']));
    expect(ids(report)).not.toContain('mtasts-missing');
    expect(find(report, 'dmarc-no-rua')).toMatchObject({ severity: 'info' });
  });

  it('is honest that DKIM "not found" may mean an unguessed selector', async () => {
    const { report } = await checkFixture('bad', 'fixture-bad.com');
    const f = report.findings.find((x) => x.id === 'dkim-not-found');
    expect(f?.detail).toMatch(/one we did not guess/);
  });

  it('uses provider-specific DKIM help when the provider is known', async () => {
    const { report } = await checkFixture('parked', 'fixture-parked.com');
    expect(report.details.mx.provider).toBeUndefined();
    const { report: weak } = await checkFixture('weak', 'fixture-weak.com');
    expect(weak.details.mx.provider).toBe('Microsoft 365');
  });

  it('gives date-stable MTA-STS ids', async () => {
    const { report } = await checkFixture('bad', 'fixture-bad.com');
    expect(find(report, 'mtasts-missing').record?.value).toBe('v=STSv1; id=2026120101');
  });
});

describe('runCheck', () => {
  afterEach(() => vi.restoreAllMocks());

  it('stays within the query budget and only calls the fixed upstream', async () => {
    for (const [f, d] of [
      ['good', 'fixture-good.com'],
      ['toomany', 'fixture-toomany.com'],
      ['edge', 'fixture-edge.com'],
    ] as const) {
      const { urls, report } = await checkFixture(f, d);
      expect(urls.length).toBeLessThanOrEqual(50);
      expect(report.meta.queries).toBe(urls.length);
      for (const u of urls) expect(u.startsWith(`${DOH_ENDPOINT}?`)).toBe(true);
    }
  });

  it('probes a user-supplied selector first', async () => {
    const { report, results, urls } = await checkFixture('edge', 'fixture-edge.com', 'custom2026');
    expect(new URL(urls.find((u) => u.includes('_domainkey'))!).searchParams.get('name')).toBe('custom2026._domainkey.fixture-edge.com');
    expect(results.dkim.userSelectorFound).toBe(true);
    expect(report.details.dkim.keys.map((k) => k.selector)).toContain('custom2026');
  });

  it('reports a user selector that was not found', async () => {
    const { report } = await checkFixture('good', 'fixture-good.com', 'nope');
    expect(ids(report)).toContain('dkim-user-selector-missing');
  });

  it('detects a domain that does not exist', async () => {
    const { results, urls } = await checkFixture('good', 'does-not-exist-fixture.com');
    expect(results.exists).toBe(false);
    expect(urls.some((u) => u.includes('_domainkey'))).toBe(false);
  });

  it('never logs anything, so looked-up domains never reach logs', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => {}));
    await checkFixture('toomany', 'fixture-toomany.com');
    await checkFixture('hostile', 'fixture-hostile.com');
    for (const s of spies) expect(s).not.toHaveBeenCalled();
  });

  it('keeps hostile TXT content as inert data', async () => {
    const { report } = await checkFixture('hostile', 'fixture-hostile.com');
    const txt = report.details.raw.find((r) => r.name === 'fixture-hostile.com' && r.type === 'TXT');
    expect(txt?.records.some((r) => r.includes('<script>'))).toBe(true);
    expect(report.details.spf.status).toBe('permerror');
    // The include target with markup is never queried
    const { urls } = await checkFixture('hostile', 'fixture-hostile.com');
    expect(urls.some((u) => u.includes('%3Cimg') || u.includes('<img'))).toBe(false);
  });
});

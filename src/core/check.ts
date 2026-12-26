/**
 * Runs every lookup for one domain and returns structured results.
 * Takes a Resolver so it can run against live DoH or recorded fixtures.
 *
 * Query budget: 6 base lookups + at most 25 DKIM selectors + at most 18 SPF
 * include/redirect fetches = 49, under the resolver's cap of 50.
 */
import { evaluateDmarc, type DmarcEvaluation } from './dmarc';
import { isDkimRecord, parseDkim, type DkimKey } from './dkim';
import { evaluateBimi, evaluateMtaSts, evaluateTlsRpt, type TagRecordEvaluation } from './extras';
import { evaluateMx, type MxEvaluation } from './mx';
import { COMMON_DKIM_SELECTORS, MAX_DKIM_SELECTORS } from './selectors';
import { evaluateSpf, parseSpf, type SpfEvaluation } from './spf';
import type { DnsResult, DnsStatus, Resolver } from './types';

export interface RawLookup {
  name: string;
  type: string;
  status: DnsStatus;
  records: string[];
}

export interface DkimResults {
  tried: string[];
  keys: DkimKey[];
  userSelector?: string;
  userSelectorFound?: boolean;
  /** Some selector lookups failed or were skipped. */
  incomplete: boolean;
}

export interface CheckResults {
  domain: string;
  /** False if the domain has no DNS records at all (NXDOMAIN). */
  exists: boolean;
  /** True if the domain is set up as one that sends no email. */
  nonSending: boolean;
  mx: MxEvaluation;
  spf: SpfEvaluation;
  dmarc: DmarcEvaluation;
  dkim: DkimResults;
  mtaSts: TagRecordEvaluation;
  tlsRpt: TagRecordEvaluation;
  bimi: TagRecordEvaluation;
  dnssec: { validated: boolean };
  raw: RawLookup[];
  queries: number;
  /** Some lookups failed or hit a limit, so results may be partial. */
  incomplete: boolean;
}

const FAILED: ReadonlySet<DnsStatus> = new Set(['error', 'servfail', 'timeout', 'budget']);

function raw(r: DnsResult): RawLookup {
  return { name: r.name, type: r.type, status: r.status, records: r.records };
}

function dmarcStatus(r: DnsResult): 'ok' | 'nodata' | 'nxdomain' | 'error' {
  return FAILED.has(r.status) ? 'error' : (r.status as 'ok' | 'nodata' | 'nxdomain');
}

export async function runCheck(domain: string, resolver: Resolver, opts: { selector?: string } = {}): Promise<CheckResults> {
  const [mxRes, txtRes, dmarcRes, stsRes, tlsRes, bimiRes] = await Promise.all([
    resolver.query(domain, 'MX'),
    resolver.query(domain, 'TXT'),
    resolver.query(`_dmarc.${domain}`, 'TXT'),
    resolver.query(`_mta-sts.${domain}`, 'TXT'),
    resolver.query(`_smtp._tls.${domain}`, 'TXT'),
    resolver.query(`default._bimi.${domain}`, 'TXT'),
  ]);

  const exists = !(mxRes.status === 'nxdomain' && txtRes.status === 'nxdomain');
  const selectors = [...new Set([...(opts.selector ? [opts.selector] : []), ...COMMON_DKIM_SELECTORS])].slice(0, MAX_DKIM_SELECTORS);

  const spfPromise = evaluateSpf(domain, FAILED.has(txtRes.status) ? [] : txtRes.records, resolver);
  const dkimPromise = exists
    ? Promise.all(selectors.map((s) => resolver.query(`${s}._domainkey.${domain}`, 'TXT')))
    : Promise.resolve([] as DnsResult[]);
  const [spf, dkimResults] = await Promise.all([spfPromise, dkimPromise]);
  if (FAILED.has(txtRes.status)) spf.status = 'temperror';

  const keys: DkimKey[] = [];
  let dkimIncomplete = false;
  dkimResults.forEach((r, i) => {
    if (FAILED.has(r.status)) dkimIncomplete = true;
    const rec = r.records.find(isDkimRecord);
    if (rec) keys.push(parseDkim(selectors[i] as string, rec));
  });

  const mx = evaluateMx(mxRes.records, mxRes.status);
  const parsedSpf = spf.records.length === 1 ? parseSpf(spf.records[0] as string) : undefined;
  const spfSendsNothing = parsedSpf !== undefined && parsedSpf.mechanisms.length === 1 && parsedSpf.all === '-' && parsedSpf.modifiers.length === 0;
  const nonSending = mx.status === 'null' || (mx.status === 'none' && spfSendsNothing);

  const rawLookups: RawLookup[] = [raw(mxRes), raw(txtRes), raw(dmarcRes), raw(stsRes), raw(tlsRes), raw(bimiRes)];
  dkimResults.forEach((r) => {
    if (r.records.length > 0) rawLookups.push(raw(r));
  });

  const dkim: DkimResults = { tried: selectors, keys, incomplete: dkimIncomplete };
  if (opts.selector) {
    dkim.userSelector = opts.selector;
    dkim.userSelectorFound = keys.some((k) => k.selector === opts.selector);
  }

  return {
    domain,
    exists,
    nonSending,
    mx,
    spf,
    dmarc: evaluateDmarc(dmarcRes.records, dmarcStatus(dmarcRes)),
    dkim,
    mtaSts: evaluateMtaSts(stsRes.records, stsRes.status),
    tlsRpt: evaluateTlsRpt(tlsRes.records, tlsRes.status),
    bimi: evaluateBimi(bimiRes.records, bimiRes.status),
    dnssec: { validated: (mxRes.ad || txtRes.ad) && exists },
    raw: rawLookups,
    queries: resolver.used,
    incomplete:
      [mxRes, txtRes, dmarcRes].some((r) => FAILED.has(r.status)) || spf.truncated || dkimIncomplete,
  };
}

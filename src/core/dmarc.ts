/** DMARC (RFC 7489) record parsing and evaluation for `_dmarc.<domain>`. */

export type DmarcPolicy = 'none' | 'quarantine' | 'reject';

export interface ParsedDmarc {
  raw: string;
  tags: Record<string, string>;
  p?: DmarcPolicy;
  sp?: DmarcPolicy;
  pct: number;
  rua: string[];
  ruf: string[];
  adkim: 'r' | 's';
  aspf: 'r' | 's';
  errors: string[];
  warnings: string[];
}

export interface DmarcEvaluation {
  status: 'none' | 'multiple' | 'invalid' | 'ok' | 'temperror';
  records: string[];
  parsed?: ParsedDmarc;
  /** Where the domain is on the none → quarantine → reject rollout path. */
  stage: 'missing' | DmarcPolicy;
}

const POLICIES: ReadonlySet<string> = new Set(['none', 'quarantine', 'reject']);
const KNOWN_TAGS: ReadonlySet<string> = new Set(['v', 'p', 'sp', 'pct', 'rua', 'ruf', 'adkim', 'aspf', 'fo', 'rf', 'ri', 'np', 't', 'psd']);
const MAILTO_RE = /^mailto:[^\s@,;!]+@[a-z0-9.-]+\.[a-z]{2,}(?:![0-9]+[kmgt]?)?$/i;

export function isDmarcRecord(txt: string): boolean {
  return /^v\s*=\s*DMARC1\s*(;|$)/i.test(txt.trim());
}

export function parseDmarc(record: string): ParsedDmarc {
  const out: ParsedDmarc = { raw: record, tags: {}, pct: 100, rua: [], ruf: [], adkim: 'r', aspf: 'r', errors: [], warnings: [] };
  const parts = record
    .split(';')
    .map((s) => s.trim())
    .filter(Boolean);
  parts.forEach((part, i) => {
    const eq = part.indexOf('=');
    if (eq === -1) {
      out.errors.push(`"${part}" is not a valid tag (expected name=value).`);
      return;
    }
    const name = part.slice(0, eq).trim().toLowerCase();
    const value = part.slice(eq + 1).trim();
    if (i === 0 && name !== 'v') out.errors.push('The record must start with "v=DMARC1".');
    if (name in out.tags) out.warnings.push(`The "${name}" tag appears more than once; only the first counts.`);
    else out.tags[name] = value;
    if (!KNOWN_TAGS.has(name)) out.warnings.push(`"${name}" is not a standard DMARC tag and will be ignored.`);
  });

  const t = out.tags;
  if (t.p !== undefined) {
    if (POLICIES.has(t.p.toLowerCase())) out.p = t.p.toLowerCase() as DmarcPolicy;
    else out.errors.push(`p=${t.p} is not valid. Use none, quarantine or reject.`);
  } else if (t.rua !== undefined) {
    // RFC 7489 6.6.3: a record with rua but no p is treated as p=none.
    out.p = 'none';
    out.warnings.push('The record has no p= tag, so receivers treat it as p=none.');
  } else {
    out.errors.push('The record has no p= tag, which is required.');
  }
  if (t.sp !== undefined) {
    if (POLICIES.has(t.sp.toLowerCase())) out.sp = t.sp.toLowerCase() as DmarcPolicy;
    else out.errors.push(`sp=${t.sp} is not valid. Use none, quarantine or reject.`);
  }
  if (t.pct !== undefined) {
    const n = /^\d{1,3}$/.test(t.pct) ? Number(t.pct) : NaN;
    if (Number.isInteger(n) && n >= 0 && n <= 100) out.pct = n;
    else out.errors.push(`pct=${t.pct} is not valid. Use a whole number from 0 to 100.`);
  }
  for (const key of ['adkim', 'aspf'] as const) {
    const v = t[key]?.toLowerCase();
    if (v === undefined) continue;
    if (v === 'r' || v === 's') out[key] = v;
    else out.errors.push(`${key}=${t[key]} is not valid. Use r (relaxed) or s (strict).`);
  }
  for (const key of ['rua', 'ruf'] as const) {
    if (t[key] === undefined) continue;
    const uris = t[key].split(',').map((s) => s.trim()).filter(Boolean);
    for (const uri of uris) {
      if (MAILTO_RE.test(uri)) out[key].push(uri);
      else out.errors.push(`${key} address "${uri}" is not a valid mailto: address.`);
    }
  }
  return out;
}

export function evaluateDmarc(txt: string[], status: 'ok' | 'nodata' | 'nxdomain' | 'error' = 'ok'): DmarcEvaluation {
  if (status === 'error') return { status: 'temperror', records: [], stage: 'missing' };
  const records = txt.filter(isDmarcRecord);
  if (records.length === 0) return { status: 'none', records, stage: 'missing' };
  const parsed = parseDmarc(records[0] as string);
  if (records.length > 1) {
    // RFC 7489 6.6.3: more than one record means no DMARC policy applies.
    return { status: 'multiple', records, parsed, stage: 'missing' };
  }
  if (parsed.errors.length > 0 && parsed.p === undefined) return { status: 'invalid', records, parsed, stage: 'missing' };
  return { status: parsed.errors.length > 0 ? 'invalid' : 'ok', records, parsed, stage: parsed.p ?? 'missing' };
}

const RANK: Record<DmarcPolicy, number> = { none: 0, quarantine: 1, reject: 2 };

export function policyRank(p: DmarcPolicy | undefined): number {
  return p === undefined ? -1 : RANK[p];
}

/**
 * Rebuild a DMARC record with some tags changed. Keeps the user's other tags
 * and their order, always starts with v=DMARC1 and puts p right after it.
 */
export function withDmarcTags(parsed: ParsedDmarc | undefined, changes: Record<string, string | null>): string {
  const tags: Array<[string, string]> = [];
  const source = parsed?.tags ?? {};
  const merged: Record<string, string | null> = { ...source, ...changes };
  merged.v = 'DMARC1';
  const order = ['v', 'p', ...Object.keys(source).filter((k) => k !== 'v' && k !== 'p'), ...Object.keys(changes)];
  const seen = new Set<string>();
  for (const k of order) {
    if (seen.has(k)) continue;
    seen.add(k);
    const v = merged[k];
    if (v !== null && v !== undefined) tags.push([k, v]);
  }
  return tags.map(([k, v]) => `${k}=${v}`).join('; ');
}

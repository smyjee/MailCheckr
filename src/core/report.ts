/** The public report shape returned by GET /api/check and rendered by the UI. */
import type { CheckResults, RawLookup } from './check';
import { buildFindings } from './findings';
import { scoreResults, type Grade, type ScoreLine } from './score';
import type { SpfNode } from './spf';
import type { Finding } from './types';

export interface Report {
  domain: string;
  score: number;
  grade: Grade;
  summary: string;
  cap?: { limit: number; reason: string };
  breakdown: ScoreLine[];
  findings: Finding[];
  details: {
    mx: { status: string; hosts: Array<{ preference: number; exchange: string }>; provider?: string };
    spf: { status: string; records: string[]; lookups: number; voidLookups: number; tree?: SpfNode };
    dmarc: { status: string; records: string[] };
    dkim: {
      tried: string[];
      keys: Array<{ selector: string; keyType: string; bits?: number; revoked: boolean; testing: boolean; record: string }>;
    };
    raw: RawLookup[];
  };
  meta: { nonSending: boolean; queries: number; incomplete: boolean; checkedAt: string };
}

const SUMMARIES: Record<Grade, string> = {
  A: 'Well protected. It is hard for anyone to send email pretending to be this domain.',
  B: 'Good protection, with a few improvements left.',
  C: 'Partly protected. Some forged email could still get through.',
  D: 'Weak protection. Forged email from this domain is likely to be delivered.',
  F: 'Not protected. Anyone can easily send email pretending to be this domain.',
};

export function buildReport(r: CheckResults, now: Date = new Date()): Report {
  const s = scoreResults(r);
  return {
    domain: r.domain,
    score: s.score,
    grade: s.grade,
    summary: SUMMARIES[s.grade],
    ...(s.cap ? { cap: s.cap } : {}),
    breakdown: s.lines,
    findings: buildFindings(r, now),
    details: {
      mx: { status: r.mx.status, hosts: r.mx.hosts, ...(r.mx.provider ? { provider: r.mx.provider.name } : {}) },
      spf: { status: r.spf.status, records: r.spf.records, lookups: r.spf.lookups, voidLookups: r.spf.voidLookups, ...(r.spf.tree ? { tree: r.spf.tree } : {}) },
      dmarc: { status: r.dmarc.status, records: r.dmarc.records },
      dkim: {
        tried: r.dkim.tried,
        keys: r.dkim.keys.map((k) => ({ selector: k.selector, keyType: k.keyType, ...(k.bits !== undefined ? { bits: k.bits } : {}), revoked: k.revoked, testing: k.testing, record: k.raw })),
      },
      raw: r.raw,
    },
    meta: { nonSending: r.nonSending, queries: r.queries, incomplete: r.incomplete, checkedAt: now.toISOString() },
  };
}

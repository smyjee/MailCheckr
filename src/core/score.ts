/**
 * Transparent scoring. Every point is explained by a ScoreLine, and the
 * rubric is documented in docs/PRD.md. Change both together.
 *
 *   SPF 30 · DMARC 35 · DKIM 20 · MX 5 · Extras 10 (MTA-STS 3, TLS-RPT 2, BIMI 2, DNSSEC 3)
 *
 * Caps: without an enforced DMARC policy anyone can still spoof the domain,
 * so the score is capped at 64 (grade D). SPF "+all" authorizes the whole
 * internet, so the score is capped at 49 (grade F).
 */
import type { CheckResults } from './check';
import { policyRank, type DmarcPolicy } from './dmarc';
import type { Area } from './types';

export type Grade = 'A' | 'B' | 'C' | 'D' | 'F';

export interface ScoreLine {
  area: Area;
  label: string;
  points: number;
  max: number;
  reason: string;
}

export interface Score {
  score: number;
  grade: Grade;
  lines: ScoreLine[];
  /** Plain-English reason a cap was applied, if one was. */
  cap?: { limit: number; reason: string };
}

export const WEIGHTS = { spf: 30, dmarc: 35, dkim: 20, mx: 5, mtasts: 3, tlsrpt: 2, bimi: 2, dnssec: 3 } as const;
export const GRADE_THRESHOLDS: ReadonlyArray<[Grade, number]> = [
  ['A', 90],
  ['B', 80],
  ['C', 65],
  ['D', 50],
  ['F', 0],
];
export const CAP_NO_ENFORCEMENT = 64;
export const CAP_SPF_PLUS_ALL = 49;

export function gradeFor(score: number): Grade {
  for (const [g, min] of GRADE_THRESHOLDS) if (score >= min) return g;
  return 'F';
}

function line(area: Area, label: string, points: number, reason: string): ScoreLine {
  const max = WEIGHTS[area];
  return { area, label, points: Math.max(0, Math.min(max, Math.round(points))), max, reason };
}

function scoreSpf(r: CheckResults): ScoreLine {
  const s = r.spf;
  const L = (p: number, why: string) => line('spf', 'SPF', p, why);
  if (s.status === 'temperror' && s.records.length === 0) return L(0, 'We could not read the SPF record (the DNS lookup failed).');
  if (s.status === 'none') return L(0, 'No SPF record.');
  if (s.status === 'multiple') return L(0, 'More than one SPF record, so SPF is broken.');
  if (s.effectiveAll === '+') return L(0, 'SPF allows any server in the world to send as you (+all).');
  if (s.status === 'permerror') return L(5, 'An SPF record exists but receivers will treat it as broken.');
  let pts = 10;
  const why: string[] = ['valid record (10)'];
  if (s.effectiveAll === '-') {
    pts += 15;
    why.push('-all, strict (15)');
  } else if (s.effectiveAll === '~') {
    pts += 12;
    why.push('~all, soft fail (12 of 15)');
  } else {
    pts += 3;
    why.push(`${s.effectiveAll === '?' ? '?all, neutral' : 'no all at the end'} (3 of 15)`);
  }
  if (s.voidLookups === 0) {
    pts += 3;
    why.push('no broken includes (3)');
  } else {
    pts += 1;
    why.push('some includes point nowhere (1 of 3)');
  }
  if (!s.usesPtr) {
    pts += 2;
    why.push('no deprecated ptr (2)');
  } else why.push('uses deprecated ptr (0 of 2)');
  return L(pts, why.join(', ') + '.');
}

const POLICY_POINTS: Record<DmarcPolicy, number> = { none: 8, quarantine: 20, reject: 28 };

function scoreDmarc(r: CheckResults): ScoreLine {
  const d = r.dmarc;
  const L = (p: number, why: string) => line('dmarc', 'DMARC', p, why);
  if (d.status === 'temperror') return L(0, 'We could not read the DMARC record (the DNS lookup failed).');
  if (d.status === 'none') return L(0, 'No DMARC record.');
  if (d.status === 'multiple') return L(0, 'More than one DMARC record, so receivers ignore DMARC.');
  const p = d.parsed;
  if (!p?.p) return L(0, 'The DMARC record has no valid policy.');
  const full = POLICY_POINTS[p.p];
  const policyPts = 8 + (full - 8) * (p.pct / 100);
  const why = [`p=${p.p}${p.pct < 100 ? ` at pct=${p.pct}` : ''} (${Math.round(policyPts)} of 28)`];
  let pts = policyPts;
  if (p.rua.length > 0) {
    pts += 4;
    why.push('reports enabled (4)');
  } else why.push('no reports, rua (0 of 4)');
  if (p.sp !== undefined && policyRank(p.sp) < policyRank(p.p)) why.push(`subdomain policy sp=${p.sp} is weaker (0 of 3)`);
  else {
    pts += 3;
    why.push('subdomains covered (3)');
  }
  if (d.status === 'invalid') {
    pts -= 5;
    why.push('record has errors (−5)');
  }
  return L(pts, why.join(', ') + '.');
}

function scoreDkim(r: CheckResults): ScoreLine {
  const L = (p: number, why: string) => line('dkim', 'DKIM', p, why);
  if (r.nonSending) return L(20, 'Not needed: this domain does not send email.');
  const usable = r.dkim.keys.filter((k) => !k.revoked && k.errors.length === 0);
  if (usable.length === 0) {
    const revoked = r.dkim.keys.some((k) => k.revoked);
    return L(
      5,
      revoked
        ? 'Only revoked DKIM keys found (5 of 20, benefit of the doubt).'
        : 'No DKIM key found at the selectors we tried. You may use one we did not guess (5 of 20, benefit of the doubt).',
    );
  }
  const rank = { strong: 3, ok: 2, weak: 1, revoked: 0, unknown: 0 } as const;
  const best = usable.reduce((a, b) => (rank[b.strength] > rank[a.strength] ? b : a));
  const base = best.strength === 'strong' ? 20 : best.strength === 'ok' ? 12 : 4;
  const desc = best.keyType === 'ed25519' ? 'Ed25519 key' : `${best.bits ?? '?'}-bit RSA key`;
  const testing = best.testing ? ', in test mode (−2)' : '';
  return L(base - (best.testing ? 2 : 0), `Best key: ${desc} at selector "${best.selector}" (${base} of 20)${testing}.`);
}

function scoreMx(r: CheckResults): ScoreLine {
  const L = (p: number, why: string) => line('mx', 'MX', p, why);
  switch (r.mx.status) {
    case 'ok':
      return L(5, 'Mail servers are set up.');
    case 'null':
      return L(5, 'Null MX correctly says this domain receives no email.');
    case 'none':
      return r.nonSending ? L(3, 'No MX records. A null MX would say "no email here" explicitly (3 of 5).') : L(2, 'No MX records, so this domain cannot receive replies or reports (2 of 5).');
    case 'invalid':
      return L(0, 'The MX records are invalid.');
    default:
      return L(0, 'We could not read the MX records.');
  }
}

function scoreExtras(r: CheckResults): ScoreLine[] {
  const na = r.nonSending;
  return [
    line('mtasts', 'MTA-STS', na || r.mtaSts.status === 'ok' ? 3 : 0, na ? 'Not needed: no email is received.' : r.mtaSts.status === 'ok' ? 'Present.' : 'Not set up.'),
    line('tlsrpt', 'TLS-RPT', na || r.tlsRpt.status === 'ok' ? 2 : 0, na ? 'Not needed: no email is received.' : r.tlsRpt.status === 'ok' ? 'Present.' : 'Not set up.'),
    line('bimi', 'BIMI', na || r.bimi.status === 'ok' ? 2 : 0, na ? 'Not needed: this domain does not send email.' : r.bimi.status === 'ok' ? 'Present.' : 'Not set up.'),
    line('dnssec', 'DNSSEC', r.dnssec.validated ? 3 : 0, r.dnssec.validated ? 'DNS answers are signed and validated.' : 'DNS answers are not signed (or not validated).'),
  ];
}

export function scoreResults(r: CheckResults): Score {
  const lines = [scoreSpf(r), scoreDmarc(r), scoreDkim(r), scoreMx(r), ...scoreExtras(r)];
  let score = lines.reduce((sum, l) => sum + l.points, 0);
  let cap: Score['cap'];

  const p = r.dmarc.status === 'ok' || r.dmarc.status === 'invalid' ? r.dmarc.parsed : undefined;
  const enforced = p?.p !== undefined && policyRank(p.p) >= 1 && p.pct > 0;
  if (r.spf.effectiveAll === '+' && score > CAP_SPF_PLUS_ALL) {
    cap = { limit: CAP_SPF_PLUS_ALL, reason: 'SPF "+all" lets anyone send as you, so the score is capped at 49.' };
  } else if (!enforced && score > CAP_NO_ENFORCEMENT) {
    cap = { limit: CAP_NO_ENFORCEMENT, reason: 'Without a DMARC policy of quarantine or reject, anyone can still spoof this domain, so the score is capped at 64.' };
  }
  if (cap) score = cap.limit;
  return { score, grade: gradeFor(score), lines, ...(cap ? { cap } : {}) };
}

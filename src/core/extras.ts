/**
 * Lower-weight extras: MTA-STS, TLS-RPT and BIMI DNS records.
 *
 * We only check the DNS side. MTA-STS policies and BIMI logos live on the
 * domain's own web server, and MailCheckr never fetches anything from the
 * domain being checked (see docs/THREAT_MODEL.md, SSRF).
 */

export interface TagRecordEvaluation {
  status: 'none' | 'multiple' | 'invalid' | 'ok' | 'temperror';
  record?: string;
  tags: Record<string, string>;
  errors: string[];
}

function parseTagList(record: string): Record<string, string> {
  const tags: Record<string, string> = {};
  for (const part of record.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim().toLowerCase();
    if (!(k in tags)) tags[k] = part.slice(eq + 1).trim();
  }
  return tags;
}

function evaluateTagRecord(
  txt: string[],
  status: string,
  version: RegExp,
  validate: (tags: Record<string, string>) => string[],
): TagRecordEvaluation {
  if (status === 'error' || status === 'servfail' || status === 'timeout' || status === 'budget') return { status: 'temperror', tags: {}, errors: [] };
  const matches = txt.filter((t) => version.test(t.trim()));
  if (matches.length === 0) return { status: 'none', tags: {}, errors: [] };
  const record = matches[0] as string;
  const tags = parseTagList(record);
  if (matches.length > 1) return { status: 'multiple', record, tags, errors: ['There is more than one record; there should be exactly one.'] };
  const errors = validate(tags);
  return { status: errors.length ? 'invalid' : 'ok', record, tags, errors };
}

export function evaluateMtaSts(txt: string[], status = 'ok'): TagRecordEvaluation {
  return evaluateTagRecord(txt, status, /^v\s*=\s*STSv1\s*(;|$)/i, (t) =>
    t.id && /^[A-Za-z0-9]{1,32}$/.test(t.id) ? [] : ['The id= value must be 1–32 letters or digits.'],
  );
}

export function evaluateTlsRpt(txt: string[], status = 'ok'): TagRecordEvaluation {
  return evaluateTagRecord(txt, status, /^v\s*=\s*TLSRPTv1\s*(;|$)/i, (t) => {
    const rua = (t.rua ?? '').split(',').map((s) => s.trim()).filter(Boolean);
    if (rua.length === 0) return ['The record needs a rua= address for reports.'];
    return rua.every((u) => /^(mailto:[^\s@]+@[^\s@]+\.[^\s@]+|https:\/\/\S+)$/i.test(u)) ? [] : ['rua= must be mailto: or https: addresses.'];
  });
}

export function evaluateBimi(txt: string[], status = 'ok'): TagRecordEvaluation {
  return evaluateTagRecord(txt, status, /^v\s*=\s*BIMI1\s*(;|$)/i, (t) => {
    if (t.l === undefined) return ['The record needs an l= tag (even if empty).'];
    if (t.l !== '' && !/^https:\/\/\S+\.svg$/i.test(t.l)) return ['l= must be an https:// link to an SVG logo.'];
    return [];
  });
}

/** Renders a Report. Every DNS-derived value goes through el()/text nodes only. */
import type { Report } from '../core/report';
import type { SpfNode } from '../core/spf';
import type { Finding, RecordFix, Severity } from '../core/types';
import { el, type Child } from './dom';

export interface RenderHooks {
  onCopy(field: string, value: string, type: RecordFix['type']): void;
}

const SEVERITY_LABEL: Record<Severity, string> = { bad: 'Fix now', warn: 'Improve', info: 'Optional', good: 'Good' };
const AREA_LABEL: Record<Finding['area'], string> = {
  mx: 'MX',
  spf: 'SPF',
  dmarc: 'DMARC',
  dkim: 'DKIM',
  mtasts: 'MTA-STS',
  tlsrpt: 'TLS-RPT',
  bimi: 'BIMI',
  dnssec: 'DNSSEC',
};

function copyButton(label: string, field: string, value: string, type: RecordFix['type'], hooks: RenderHooks): HTMLButtonElement {
  const b = el('button', { type: 'button', class: 'secondary copy', 'aria-label': label }, 'Copy');
  b.addEventListener('click', () => hooks.onCopy(field, value, type));
  return b;
}

function recordBlock(r: RecordFix, hooks: RenderHooks): HTMLElement {
  const row = (name: string, value: string, extra?: Child) =>
    el('tr', {}, el('th', { scope: 'row' }, name), el('td', {}, el('code', {}, value), extra), el('td', { class: 'num' }, copyButton(`Copy ${name.toLowerCase()}`, name, value, r.type, hooks)));
  const fullName = r.host === r.fqdn ? null : el('span', { class: 'hint' }, ' ', `(full name: ${r.fqdn})`);
  return el(
    'div',
    { class: 'record' },
    el('p', { class: 'record-title' }, 'Add this DNS record'),
    el(
      'table',
      { class: 'record-table' },
      el('caption', { class: 'visually-hidden' }, 'DNS record to add'),
      el('tbody', {}, row('Host', r.host, fullName), row('Type', r.type), row('Value', r.value)),
    ),
    r.note ? el('p', { class: 'record-note' }, r.note) : null,
  );
}

function findingItem(f: Finding, hooks: RenderHooks): HTMLElement {
  return el(
    'li',
    { class: `finding sev-${f.severity}`, 'data-finding': f.id },
    el('h4', {}, el('span', { class: `badge sev-${f.severity}` }, SEVERITY_LABEL[f.severity]), f.title, ' ', el('span', { class: 'area-tag' }, AREA_LABEL[f.area])),
    el('p', {}, f.detail),
    f.fix ? el('p', { class: 'fix' }, f.fix) : null,
    f.record ? recordBlock(f.record, hooks) : null,
  );
}

function gradeCard(r: Report): HTMLElement {
  return el(
    'div',
    { class: 'grade-card' },
    el('div', { class: `grade-letter grade-${r.grade}`, role: 'img', 'aria-label': `Grade ${r.grade}` }, r.grade),
    el(
      'div',
      { class: 'grade-meta' },
      el('p', { class: 'domain-name' }, r.domain),
      el('p', { class: 'score-line' }, `${r.score} out of 100`),
      el('p', {}, r.summary),
      r.cap ? el('p', { class: 'cap-note' }, r.cap.reason) : null,
      r.meta.incomplete ? el('p', { class: 'partial-note' }, 'Some lookups failed or hit our safety limits, so parts of this result may be incomplete. Try again in a minute.') : null,
    ),
  );
}

function breakdown(r: Report): HTMLElement {
  const total = r.breakdown.reduce((a, l) => a + l.points, 0);
  return el(
    'table',
    { class: 'breakdown' },
    el('caption', { class: 'visually-hidden' }, 'Points per check'),
    el('thead', {}, el('tr', {}, el('th', { scope: 'col' }, 'Check'), el('th', { scope: 'col', class: 'num' }, 'Points'), el('th', { scope: 'col' }, 'Why'))),
    el('tbody', {}, ...r.breakdown.map((l) => el('tr', {}, el('th', { scope: 'row' }, l.label), el('td', { class: 'num' }, `${l.points} / ${l.max}`), el('td', {}, l.reason)))),
    el(
      'tfoot',
      {},
      el('tr', {}, el('td', {}, 'Total'), el('td', { class: 'num' }, `${total} / 100`), el('td', {}, '')),
      r.cap ? el('tr', {}, el('td', {}, 'Cap'), el('td', { class: 'num' }, `${r.score} / 100`), el('td', {}, r.cap.reason)) : null,
    ),
  );
}

function spfTree(node: SpfNode): HTMLElement {
  return el(
    'li',
    {},
    `${node.via === 'root' ? '' : node.via === 'include' ? 'include: ' : 'redirect= '}${node.domain}`,
    node.record ? el('div', { class: 'raw' }, node.record) : null,
    node.problem ? el('div', { class: 'hint' }, node.problem) : null,
    node.children.length ? el('ul', { class: 'tree' }, ...node.children.map(spfTree)) : null,
  );
}

function technical(r: Report): HTMLElement {
  const d = r.details;
  return el(
    'details',
    { class: 'technical' },
    el('summary', {}, 'Technical details'),
    el('p', { class: 'hint' }, `${r.meta.queries} DNS queries via Cloudflare DNS-over-HTTPS · checked ${new Date(r.meta.checkedAt).toLocaleString()}`),
    el('h3', {}, 'DNS lookups'),
    ...d.raw.map((x) =>
      el(
        'div',
        {},
        el('p', {}, el('code', {}, `${x.name} ${x.type}`), ` · ${x.status === 'ok' ? `${x.records.length} record${x.records.length === 1 ? '' : 's'}` : x.status}`),
        x.records.length ? el('pre', { class: 'raw' }, x.records.join('\n')) : null,
      ),
    ),
    el('h3', {}, `SPF lookups: ${d.spf.lookups} of 10 · void lookups: ${d.spf.voidLookups} of 2`),
    d.spf.tree ? el('ul', { class: 'tree' }, spfTree(d.spf.tree)) : el('p', {}, 'No SPF record.'),
    el('h3', {}, 'DKIM'),
    el('p', {}, 'Selectors tried: ', el('code', {}, d.dkim.tried.join(', '))),
    d.dkim.keys.length
      ? el(
          'ul',
          {},
          ...d.dkim.keys.map((k) => el('li', {}, el('code', {}, k.selector), ` · ${k.keyType}${k.bits ? ` ${k.bits}-bit` : ''}${k.revoked ? ' · revoked' : ''}${k.testing ? ' · test mode' : ''}`)),
        )
      : el('p', {}, 'No DKIM keys found at these selectors.'),
  );
}

export function renderReport(r: Report, hooks: RenderHooks, explain: HTMLElement | null): DocumentFragment {
  const frag = document.createDocumentFragment();
  const problems = r.findings.filter((f) => f.severity !== 'good');
  const good = r.findings.filter((f) => f.severity === 'good');
  frag.append(
    gradeCard(r),
    el('h3', { class: 'section-title' }, problems.length ? `What to fix (${problems.length})` : 'Nothing to fix'),
    problems.length ? el('ul', { class: 'findings' }, ...problems.map((f) => findingItem(f, hooks))) : el('p', {}, 'Great work. There is nothing left to improve.'),
    good.length ? el('h3', { class: 'section-title' }, `Already working (${good.length})`) : '',
    good.length ? el('ul', { class: 'findings' }, ...good.map((f) => findingItem(f, hooks))) : '',
    el('h3', { class: 'section-title' }, 'Why this score'),
    breakdown(r),
  );
  if (explain) frag.append(explain);
  frag.append(technical(r));
  return frag;
}

/**
 * SPF (RFC 7208) parsing and recursive evaluation of include/redirect chains.
 *
 * We resolve only what is needed to count lookups and find the effective
 * "all" policy: TXT records of include and redirect targets. The other
 * DNS-querying mechanisms (a, mx, ptr, exists) are counted toward the
 * 10-lookup limit but not resolved, which keeps the per-request query budget small.
 */
import type { Resolver } from './types';

export type Qualifier = '+' | '-' | '~' | '?';
export type MechanismKind = 'all' | 'include' | 'a' | 'mx' | 'ptr' | 'ip4' | 'ip6' | 'exists';

export interface SpfMechanism {
  qualifier: Qualifier;
  kind: MechanismKind;
  value?: string;
  raw: string;
}

export interface SpfModifier {
  name: string;
  value: string;
  raw: string;
}

export interface ParsedSpf {
  raw: string;
  terms: Array<SpfMechanism | SpfModifier>;
  mechanisms: SpfMechanism[];
  modifiers: SpfModifier[];
  redirect?: string;
  all?: Qualifier;
  usesPtr: boolean;
  usesMacros: boolean;
  errors: string[];
}

export const SPF_LOOKUP_LIMIT = 10;
export const SPF_VOID_LIMIT = 2;
export const SPF_MAX_DEPTH = 10;
/** Max include/redirect TXT fetches per check. Above the limit of 10 so we can show the real total. */
export const SPF_MAX_FETCHES = 18;

const MECHANISMS: ReadonlySet<string> = new Set(['all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists']);
const DNS_MECHANISMS: ReadonlySet<MechanismKind> = new Set(['include', 'a', 'mx', 'ptr', 'exists']);
const DOMAIN_SPEC_RE = /^(?:[a-z0-9_-]+|%\{[a-z][0-9]*r?[-.+,/_=]*\}|%%|%_|%-)(?:\.(?:[a-z0-9_-]+|%\{[a-z][0-9]*r?[-.+,/_=]*\}))*\.?$/i;
const IPV4_CIDR_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(\/(3[0-2]|[12]?\d))?$/;
const IPV6_CIDR_RE = /^[0-9a-f:.]*:[0-9a-f:.]*(\/(12[0-8]|1[01]\d|[1-9]?\d))?$/i;
const CIDR_SUFFIX_RE = /^(\/(3[0-2]|[12]?\d))?(\/\/(12[0-8]|1[01]\d|[1-9]?\d))?$/;

export function isSpfRecord(txt: string): boolean {
  return /^v=spf1(\s|$)/i.test(txt.trim());
}

function validDomainSpec(spec: string): boolean {
  return spec.length > 0 && spec.length <= 253 && DOMAIN_SPEC_RE.test(spec) && spec.includes('.');
}

export function parseSpf(record: string): ParsedSpf {
  const out: ParsedSpf = {
    raw: record,
    terms: [],
    mechanisms: [],
    modifiers: [],
    usesPtr: false,
    usesMacros: false,
    errors: [],
  };
  const parts = record.trim().split(/\s+/);
  if (!/^v=spf1$/i.test(parts[0] ?? '')) {
    out.errors.push('The record does not start with "v=spf1".');
    return out;
  }
  for (const term of parts.slice(1)) {
    if (term.includes('%')) out.usesMacros = true;
    const mod = /^([a-z][a-z0-9_.-]*)=(.*)$/i.exec(term);
    if (mod) {
      const name = (mod[1] as string).toLowerCase();
      const value = mod[2] as string;
      if ((name === 'redirect' || name === 'exp') && out.modifiers.some((m) => m.name === name)) {
        out.errors.push(`"${name}=" appears more than once.`);
      }
      if ((name === 'redirect' || name === 'exp') && !validDomainSpec(value)) {
        out.errors.push(`"${term}" does not point to a valid domain.`);
      }
      const m: SpfModifier = { name, value, raw: term };
      out.modifiers.push(m);
      out.terms.push(m);
      if (name === 'redirect' && out.redirect === undefined) out.redirect = value.toLowerCase().replace(/\.$/, '');
      continue;
    }

    let qualifier: Qualifier = '+';
    let body = term;
    if (/^[+\-~?]/.test(body)) {
      qualifier = body[0] as Qualifier;
      body = body.slice(1);
    }
    const m = /^([a-z0-9]+)(?::(.*?))?((?:\/\/?\d+)*)$/i.exec(body);
    const kind = m?.[1]?.toLowerCase();
    if (!m || !kind || !MECHANISMS.has(kind)) {
      out.errors.push(`"${term}" is not a valid SPF mechanism.`);
      continue;
    }
    const arg = m[2];
    const cidr = m[3] ?? '';
    const mech: SpfMechanism = { qualifier, kind: kind as MechanismKind, raw: term };
    let bad = false;
    switch (kind) {
      case 'all':
        bad = arg !== undefined || cidr !== '';
        break;
      case 'include':
      case 'exists':
        bad = arg === undefined || !validDomainSpec(arg) || cidr !== '';
        break;
      case 'a':
      case 'mx':
        bad = (arg !== undefined && !validDomainSpec(arg)) || !CIDR_SUFFIX_RE.test(cidr);
        break;
      case 'ptr':
        bad = (arg !== undefined && !validDomainSpec(arg)) || cidr !== '';
        out.usesPtr = true;
        break;
      case 'ip4':
        bad = arg === undefined || !IPV4_CIDR_RE.test(arg + cidr);
        break;
      case 'ip6':
        // The regex split puts a trailing /len in `cidr`; ip6 values contain colons.
        bad = !IPV6_CIDR_RE.test(body.slice(4));
        break;
    }
    if (bad) {
      out.errors.push(`"${term}" has invalid syntax.`);
      continue;
    }
    if (kind === 'ip6') mech.value = body.slice(4);
    else if (arg !== undefined) mech.value = kind === 'ip4' ? arg + cidr : arg.toLowerCase().replace(/\.$/, '');
    out.mechanisms.push(mech);
    out.terms.push(mech);
    if (kind === 'all' && out.all === undefined) out.all = qualifier;
  }
  return out;
}

export interface SpfNode {
  domain: string;
  via: 'root' | 'include' | 'redirect';
  record?: string;
  /** Why this node could not be fully evaluated, if it could not. */
  problem?: string;
  children: SpfNode[];
}

export interface SpfEvaluation {
  status: 'none' | 'multiple' | 'ok' | 'permerror' | 'temperror';
  /** All v=spf1 records found at the domain. */
  records: string[];
  parsed?: ParsedSpf;
  /** Effective "all" qualifier after following redirect=, or null if there is none. */
  effectiveAll: Qualifier | null;
  lookups: number;
  voidLookups: number;
  voidDomains: string[];
  usesPtr: boolean;
  usesMacros: boolean;
  errors: string[];
  tree?: SpfNode;
  /** True if we stopped early (lookup limit, depth, query budget). */
  truncated: boolean;
}

const VOID = new Set(['nxdomain', 'nodata']);

export async function evaluateSpf(domain: string, rootTxt: string[], resolver: Resolver): Promise<SpfEvaluation> {
  const records = rootTxt.filter(isSpfRecord);
  const ev: SpfEvaluation = {
    status: 'ok',
    records,
    effectiveAll: null,
    lookups: 0,
    voidLookups: 0,
    voidDomains: [],
    usesPtr: false,
    usesMacros: false,
    errors: [],
    truncated: false,
  };
  if (records.length === 0) {
    ev.status = 'none';
    return ev;
  }
  if (records.length > 1) {
    ev.status = 'multiple';
    ev.errors.push(`Found ${records.length} SPF records. A domain must have exactly one, or receivers treat SPF as broken.`);
  }

  const permerror = (msg: string) => {
    if (!ev.errors.includes(msg)) ev.errors.push(msg);
    if (ev.status === 'ok') ev.status = 'permerror';
  };

  let fetches = 0;

  const resolveChild = async (child: SpfNode, depth: number, path: string[]): Promise<Qualifier | null> => {
    if (child.domain.includes('%')) {
      child.problem = 'Uses SPF macros, which depend on the sending server, so it cannot be checked here.';
      return null;
    }
    if (path.includes(child.domain)) {
      child.problem = 'Loop: this domain includes itself.';
      permerror(`SPF includes loop back to ${child.domain}.`);
      return null;
    }
    if (depth > SPF_MAX_DEPTH) {
      child.problem = 'Not checked: includes are nested too deeply.';
      ev.truncated = true;
      permerror('SPF includes are nested too deeply.');
      return null;
    }
    if (fetches >= SPF_MAX_FETCHES) {
      child.problem = 'Not checked: we stopped following includes at our safety limit.';
      ev.truncated = true;
      return null;
    }
    fetches++;
    const res = await resolver.query(child.domain, 'TXT');
    if (res.status === 'budget' || res.status === 'timeout' || res.status === 'servfail' || res.status === 'error') {
      child.problem = res.status === 'servfail' || res.status === 'error' ? 'The DNS lookup failed.' : 'Not checked: the lookup took too long or hit our safety limit.';
      ev.truncated = true;
      return null;
    }
    if (VOID.has(res.status)) {
      ev.voidLookups++;
      ev.voidDomains.push(child.domain);
    }
    const spf = res.records.filter(isSpfRecord);
    if (spf.length !== 1) {
      child.problem = spf.length === 0 ? 'This domain has no SPF record.' : 'This domain has more than one SPF record.';
      permerror(`${child.via === 'include' ? 'include:' : 'redirect='}${child.domain} does not point to exactly one SPF record.`);
      return null;
    }
    child.record = spf[0];
    return walk(child, parseSpf(spf[0] as string), depth, [...path, child.domain]);
  };

  // Walk one record depth-first, in order, like a receiver would. Keeps
  // counting past the limit (within our fetch cap) so we can report the
  // real total. Returns the record's effective "all" (following redirect=).
  const walk = async (node: SpfNode, parsed: ParsedSpf, depth: number, path: string[]): Promise<Qualifier | null> => {
    if (parsed.usesPtr) ev.usesPtr = true;
    if (parsed.usesMacros) ev.usesMacros = true;
    for (const e of parsed.errors) permerror(node.via === 'root' ? e : `In ${node.domain}: ${e}`);

    for (const m of parsed.mechanisms) {
      if (!DNS_MECHANISMS.has(m.kind)) continue;
      ev.lookups++;
      if (m.kind === 'include' && m.value) {
        const child: SpfNode = { domain: m.value, via: 'include', children: [] };
        node.children.push(child);
        await resolveChild(child, depth + 1, path);
      }
    }
    if (parsed.all !== undefined) return parsed.all;
    // redirect= is ignored when the record has an "all" mechanism (RFC 7208 6.1).
    if (parsed.redirect) {
      ev.lookups++;
      const child: SpfNode = { domain: parsed.redirect, via: 'redirect', children: [] };
      node.children.push(child);
      return resolveChild(child, depth + 1, path);
    }
    return null;
  };

  const parsed = parseSpf(records[0] as string);
  ev.parsed = parsed;
  ev.tree = { domain, via: 'root', record: records[0], children: [] };
  ev.effectiveAll = await walk(ev.tree, parsed, 0, [domain]);

  if (ev.lookups > SPF_LOOKUP_LIMIT) {
    permerror(`SPF needs ${ev.lookups} DNS lookups. The limit is ${SPF_LOOKUP_LIMIT}, so receivers will treat SPF as broken.`);
  }
  if (ev.voidLookups > SPF_VOID_LIMIT) {
    permerror(`SPF points to ${ev.voidLookups} domains that do not exist or have no records. More than ${SPF_VOID_LIMIT} makes SPF fail.`);
  }
  if (ev.status === 'ok' && ev.truncated && ev.lookups <= SPF_LOOKUP_LIMIT) ev.status = 'temperror';
  return ev;
}

/**
 * Return the record with its "all" term replaced (or added at the end).
 * Callers should not use this on records that rely on redirect=, because an
 * "all" term makes receivers ignore the redirect.
 */
export function withAll(parsed: ParsedSpf, qualifier: Qualifier): string {
  const terms = parsed.terms.filter((t) => !('kind' in t && t.kind === 'all'));
  return ['v=spf1', ...terms.map((t) => t.raw), `${qualifier}all`].join(' ');
}

/** Return the record without the given terms. */
export function withoutTerms(parsed: ParsedSpf, drop: (t: SpfMechanism | SpfModifier) => boolean): string {
  return ['v=spf1', ...parsed.terms.filter((t) => !drop(t)).map((t) => t.raw)].join(' ');
}

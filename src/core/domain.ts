/**
 * Strict domain validation, shared by the browser and the Pages Function so both
 * sides accept and reject exactly the same inputs.
 *
 * The output is always a lowercase ASCII (punycode) hostname that is safe to
 * pass as the `name` parameter of a DNS-over-HTTPS query. It is never used to
 * build a URL or a hostname to connect to.
 */

export type DomainResult = { ok: true; domain: string } | { ok: false; reason: string };
export type SelectorResult = { ok: true; selector: string } | { ok: false; reason: string };

export const MAX_DOMAIN_LENGTH = 253;
const MAX_INPUT_LENGTH = 1024;

/**
 * Special-use and private-network suffixes. Looking these up on the public
 * internet is meaningless at best and a probe of internal naming at worst.
 */
export const BLOCKED_TLDS: ReadonlySet<string> = new Set([
  'localhost',
  'local',
  'localdomain',
  'internal',
  'intranet',
  'private',
  'corp',
  'home',
  'lan',
  'arpa', // includes in-addr.arpa, ip6.arpa and home.arpa
  'test',
  'example',
  'invalid',
  'onion',
  'alt',
]);

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
// Letters, marks and digits from any script (for IDN), plus dot and hyphen.
const ALLOWED_INPUT_RE = /^[\p{L}\p{M}\p{N}.-]+$/u;

/**
 * Be forgiving about what people paste (a URL or an email address) but strict
 * about what comes out.
 */
function extractHost(raw: string): string {
  let s = raw.trim();
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, ''); // scheme
  s = s.replace(/[/?#].*$/s, ''); // path, query, fragment
  const at = s.split('@');
  if (at.length === 2 && at[0] !== '' && at[1] !== '') s = at[1] as string; // you@example.com
  return s;
}

function toAscii(host: string): string | null {
  try {
    // WHATWG URL applies IDNA (UTS #46) mapping and punycode in both browsers and Workers.
    return new URL(`http://${host}`).hostname;
  } catch {
    return null;
  }
}

export function validateDomain(input: unknown): DomainResult {
  if (typeof input !== 'string') return { ok: false, reason: 'Enter a domain name, like example.com.' };
  if (input.length > MAX_INPUT_LENGTH) return { ok: false, reason: 'That is too long to be a domain name.' };

  let host = extractHost(input);
  if (host === '') return { ok: false, reason: 'Enter a domain name, like example.com.' };
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (host.startsWith('[') || host.includes(':')) {
    return { ok: false, reason: 'IP addresses and ports are not supported. Enter a domain name.' };
  }
  if (!ALLOWED_INPUT_RE.test(host)) {
    return { ok: false, reason: 'A domain can only contain letters, numbers, hyphens and dots.' };
  }

  const ascii = toAscii(host);
  if (ascii === null || ascii === '') return { ok: false, reason: 'That does not look like a valid domain name.' };
  const domain = ascii.toLowerCase();

  if (IPV4_RE.test(domain)) return { ok: false, reason: 'IP addresses are not supported. Enter a domain name.' };
  if (domain.length > MAX_DOMAIN_LENGTH) return { ok: false, reason: 'A domain name can be at most 253 characters.' };

  const labels = domain.split('.');
  if (labels.length < 2) return { ok: false, reason: 'Enter a full domain name with a dot, like example.com.' };
  for (const label of labels) {
    if (label.length === 0) return { ok: false, reason: 'A domain name cannot contain empty parts (“..”).' };
    if (label.length > 63) return { ok: false, reason: 'Each part of a domain name can be at most 63 characters.' };
    if (!LABEL_RE.test(label)) {
      return { ok: false, reason: 'Each part of a domain must start and end with a letter or number.' };
    }
  }

  const tld = labels[labels.length - 1] as string;
  if (!TLD_RE.test(tld)) return { ok: false, reason: 'That does not end in a valid top-level domain.' };
  if (BLOCKED_TLDS.has(tld)) {
    return { ok: false, reason: 'Local, internal and reserved names cannot be checked. Enter a public domain.' };
  }

  return { ok: true, domain };
}

const SELECTOR_LABEL_RE = /^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$/;

/**
 * Validate a user-supplied DKIM selector. Accepts "s1" and also a pasted
 * "s1._domainkey.example.com", keeping only the selector part.
 */
export function validateSelector(input: unknown): SelectorResult {
  if (typeof input !== 'string') return { ok: false, reason: 'Enter a DKIM selector, like "s1".' };
  let s = input.trim().toLowerCase();
  const dk = s.indexOf('._domainkey');
  if (dk !== -1) s = s.slice(0, dk);
  if (s === '') return { ok: false, reason: 'Enter a DKIM selector, like "s1".' };
  if (s.length > 63) return { ok: false, reason: 'A DKIM selector can be at most 63 characters.' };
  const labels = s.split('.');
  if (labels.length > 3 || !labels.every((l) => SELECTOR_LABEL_RE.test(l))) {
    return { ok: false, reason: 'A selector can only contain letters, numbers, hyphens and underscores.' };
  }
  return { ok: true, selector: s };
}

/**
 * DNS-over-HTTPS client for Cloudflare's public JSON API.
 *
 * Security properties (see docs/THREAT_MODEL.md):
 * - One fixed upstream origin. The queried name only ever goes into the `name`
 *   query parameter; it is never used to build a hostname or a URL to fetch.
 * - Per-request budget on upstream queries, bounded concurrency, a timeout on
 *   every call and an overall deadline.
 * - Responses are size-capped and parsed defensively.
 * - Nothing is logged.
 */
import type { DnsResult, DnsStatus, RRType, Resolver } from '../core/types';

export const DOH_ENDPOINT = 'https://cloudflare-dns.com/dns-query';

const TYPE_NUM: Record<RRType, number> = { A: 1, CNAME: 5, MX: 15, TXT: 16, AAAA: 28 };
const MAX_RESPONSE_BYTES = 64 * 1024;
// Names we are willing to send upstream: LDH labels plus underscore (for _dmarc etc.).
const QUERY_NAME_RE = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$/;

export interface DohOptions {
  fetch?: typeof fetch;
  /** Max upstream queries per resolver (per API request). */
  maxQueries?: number;
  /** Timeout for each upstream call. */
  timeoutMs?: number;
  /** Max upstream calls in flight. */
  concurrency?: number;
  /** Overall deadline for all calls made by this resolver. */
  deadlineMs?: number;
}

export const DEFAULT_DOH_OPTIONS = {
  maxQueries: 50,
  timeoutMs: 3000,
  concurrency: 6,
  deadlineMs: 8000,
} as const;

interface DohAnswer {
  name?: unknown;
  type?: unknown;
  data?: unknown;
}

/**
 * Turn DoH TXT `data` (one or more quoted character-strings, with
 * RFC 1035 escapes) into the single string a TXT record represents.
 */
export function parseTxtData(data: string): string {
  const trimmed = data.trim();
  if (!trimmed.startsWith('"')) return trimmed;
  let out = '';
  let i = 0;
  while (i < trimmed.length) {
    const ch = trimmed[i] as string;
    if (ch !== '"') {
      i++;
      continue; // whitespace between strings
    }
    i++;
    while (i < trimmed.length && trimmed[i] !== '"') {
      const c = trimmed[i] as string;
      if (c === '\\' && i + 1 < trimmed.length) {
        const next = trimmed.slice(i + 1, i + 4);
        if (/^\d{3}$/.test(next)) {
          out += String.fromCharCode(Number(next));
          i += 4;
        } else {
          out += trimmed[i + 1];
          i += 2;
        }
      } else {
        out += c;
        i++;
      }
    }
    i++; // closing quote
  }
  return out;
}

function statusFrom(code: unknown, count: number): DnsStatus {
  if (code === 0) return count > 0 ? 'ok' : 'nodata';
  if (code === 3) return 'nxdomain';
  if (code === 2) return 'servfail';
  return 'error';
}

export function createDohResolver(options: DohOptions = {}): Resolver {
  const doFetch = options.fetch ?? globalThis.fetch.bind(globalThis);
  const maxQueries = options.maxQueries ?? DEFAULT_DOH_OPTIONS.maxQueries;
  const timeoutMs = options.timeoutMs ?? DEFAULT_DOH_OPTIONS.timeoutMs;
  const concurrency = options.concurrency ?? DEFAULT_DOH_OPTIONS.concurrency;
  const deadlineAt = Date.now() + (options.deadlineMs ?? DEFAULT_DOH_OPTIONS.deadlineMs);

  const memo = new Map<string, Promise<DnsResult>>();
  let used = 0;
  let active = 0;
  const waiting: Array<() => void> = [];

  const acquire = async () => {
    if (active >= concurrency) await new Promise<void>((resolve) => waiting.push(resolve));
    active++;
  };
  const release = () => {
    active--;
    waiting.shift()?.();
  };

  async function send(name: string, type: RRType): Promise<DnsResult> {
    const result = (status: DnsStatus, records: string[] = [], ad = false): DnsResult => ({ name, type, status, records, ad });

    if (!QUERY_NAME_RE.test(name)) return result('error');
    if (used >= maxQueries) return result('budget');
    if (Date.now() >= deadlineAt) return result('timeout');
    used++;

    await acquire();
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const remaining = Math.min(timeoutMs, deadlineAt - Date.now());
      if (remaining <= 0) return result('timeout');
      const url = new URL(DOH_ENDPOINT);
      url.searchParams.set('name', name);
      url.searchParams.set('type', type);
      url.searchParams.set('do', '1');
      // Race against our own timer so a fetch that ignores its signal still times out.
      const timedOut = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          const err = new Error('DoH timeout');
          err.name = 'TimeoutError';
          controller.abort(err);
          reject(err);
        }, remaining);
      });
      const exchange = (async () => {
        const res = await doFetch(url.toString(), {
          method: 'GET',
          headers: { accept: 'application/dns-json' },
          // Never follow redirects. ('error' is not supported by the Workers runtime;
          // with 'manual' a 3xx is simply not ok and is treated as a failure.)
          redirect: 'manual',
          signal: controller.signal,
        });
        return { ok: res.ok, text: res.ok ? await res.text() : '' };
      })();
      const res = await Promise.race([exchange, timedOut]);
      if (!res.ok) return result('error');
      const text = res.text;
      if (text.length > MAX_RESPONSE_BYTES) return result('error');
      const body = JSON.parse(text) as { Status?: unknown; AD?: unknown; Answer?: unknown };
      const want = TYPE_NUM[type];
      const answers = Array.isArray(body.Answer) ? (body.Answer as DohAnswer[]) : [];
      const records = answers
        .filter((a) => a.type === want && typeof a.data === 'string')
        .map((a) => (type === 'TXT' ? parseTxtData(a.data as string) : (a.data as string)));
      return result(statusFrom(body.Status, records.length), records, body.AD === true);
    } catch (err) {
      const name = (err as { name?: string } | null)?.name;
      return result(name === 'TimeoutError' || name === 'AbortError' ? 'timeout' : 'error');
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      release();
    }
  }

  return {
    query(rawName: string, type: RRType): Promise<DnsResult> {
      const name = rawName.toLowerCase().replace(/\.$/, '');
      const key = `${type} ${name}`;
      let p = memo.get(key);
      if (!p) {
        p = send(name, type);
        memo.set(key, p);
      }
      return p;
    },
    get used() {
      return used;
    },
  };
}

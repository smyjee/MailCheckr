/**
 * Runs a full check in the visitor's browser. Lookups go straight from the
 * browser to Cloudflare DNS-over-HTTPS (one fixed endpoint), so no MailCheckr
 * server ever sees the domain.
 */
import { runCheck } from '../core/check';
import { buildReport, type Report } from '../core/report';
import type { DnsStatus } from '../core/types';
import { createDohResolver } from '../dns/doh';

export class CheckError extends Error {
  constructor(
    message: string,
    readonly code: 'not_found' | 'unreachable',
  ) {
    super(message);
  }
}

const FAILED: ReadonlySet<DnsStatus> = new Set(['error', 'servfail', 'timeout', 'budget']);

export async function checkDomain(domain: string, selector?: string, fetchImpl?: typeof fetch): Promise<Report> {
  const resolver = createDohResolver(fetchImpl ? { fetch: fetchImpl } : {});
  const results = await runCheck(domain, resolver, selector ? { selector } : {});
  if (results.raw.every((r) => FAILED.has(r.status))) {
    throw new CheckError(
      'Could not reach Cloudflare DNS from your browser. Check your connection, or whether a privacy extension or network filter is blocking cloudflare-dns.com, then try again.',
      'unreachable',
    );
  }
  if (!results.exists) throw new CheckError('We could not find that domain in DNS. Check the spelling.', 'not_found');
  return buildReport(results);
}

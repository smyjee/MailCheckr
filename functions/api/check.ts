/**
 * GET /api/check?domain=example.com[&selector=s1]
 *
 * Looks the domain up through Cloudflare DNS-over-HTTPS only, and returns a
 * scored report. The domain is never logged or stored, and responses are not
 * cached at the edge.
 */
import { runCheck } from '../../src/core/check';
import { validateDomain, validateSelector } from '../../src/core/domain';
import { buildReport } from '../../src/core/report';
import { createDohResolver } from '../../src/dns/doh';
import type { Env } from '../_lib/env';
import { rateLimit } from '../_lib/rateLimit';
import { error, json } from '../_lib/responses';

export const CHECKS_PER_MINUTE = 20;

export const onRequestGet: PagesFunction<Env> = async ({ request, env }) => {
  const url = new URL(request.url);
  const d = validateDomain(url.searchParams.get('domain') ?? '');
  if (!d.ok) return error(400, 'invalid_domain', d.reason);

  let selector: string | undefined;
  const rawSelector = url.searchParams.get('selector');
  if (rawSelector !== null && rawSelector.trim() !== '') {
    const s = validateSelector(rawSelector);
    if (!s.ok) return error(400, 'invalid_selector', s.reason);
    selector = s.selector;
  }

  if (!(await rateLimit(request, env, { bucket: 'check', perMinute: CHECKS_PER_MINUTE }))) {
    return error(429, 'rate_limited', 'Too many checks. Please wait a minute and try again.', { 'retry-after': '60' });
  }

  try {
    const resolver = createDohResolver();
    const results = await runCheck(d.domain, resolver, selector ? { selector } : {});
    if (!results.exists) return error(404, 'not_found', 'We could not find that domain in DNS. Check the spelling.');
    return json(buildReport(results));
  } catch {
    // Deliberately generic, and deliberately not logged: the error could carry the domain.
    return error(500, 'check_failed', 'Something went wrong while checking. Please try again.');
  }
};

export const onRequest: PagesFunction<Env> = async () => error(405, 'method_not_allowed', 'Use GET.', { allow: 'GET' });

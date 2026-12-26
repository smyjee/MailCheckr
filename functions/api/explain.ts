/**
 * POST /api/explain  { domain, selector?, turnstileToken }
 *
 * Optional. Re-runs the check server-side (so the client cannot inject its
 * own "findings" into the prompt), then asks Workers AI for a friendlier
 * explanation. Protected by Turnstile, a same-origin check and a rate limit.
 * Any failure returns an error and the page keeps showing the templated
 * explanations.
 */
import { runCheck } from '../../src/core/check';
import { validateDomain, validateSelector } from '../../src/core/domain';
import { buildMessages, cleanOutput } from '../../src/core/explainPrompt';
import { buildReport } from '../../src/core/report';
import { createDohResolver } from '../../src/dns/doh';
import type { Env } from '../_lib/env';
import { rateLimit } from '../_lib/rateLimit';
import { error, json, readJson, sameOrigin } from '../_lib/responses';
import { verifyTurnstile } from '../_lib/turnstile';

export const DEFAULT_AI_MODEL = '@cf/meta/llama-3.1-8b-instruct';
export const EXPLAINS_PER_MINUTE = 3;
const AI_TIMEOUT_MS = 20_000;

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  if (!env.AI || !env.TURNSTILE_SECRET_KEY) return error(503, 'ai_unavailable', 'Detailed explanations are not switched on.');
  if (!sameOrigin(request)) return error(403, 'forbidden', 'Cross-site requests are not allowed.');

  const body = (await readJson(request, 4096)) as { domain?: unknown; selector?: unknown; turnstileToken?: unknown } | undefined;
  if (!body || typeof body !== 'object') return error(400, 'bad_request', 'Expected a small JSON body.');
  const d = validateDomain(body.domain);
  if (!d.ok) return error(400, 'invalid_domain', d.reason);
  let selector: string | undefined;
  if (typeof body.selector === 'string' && body.selector.trim() !== '') {
    const s = validateSelector(body.selector);
    if (!s.ok) return error(400, 'invalid_selector', s.reason);
    selector = s.selector;
  }

  if (!(await rateLimit(request, env, { bucket: 'explain', perMinute: EXPLAINS_PER_MINUTE }))) {
    return error(429, 'rate_limited', 'Too many requests. Please wait a minute and try again.', { 'retry-after': '60' });
  }
  if (!(await verifyTurnstile(body.turnstileToken, env.TURNSTILE_SECRET_KEY))) {
    return error(403, 'turnstile_failed', 'The human check failed. Please try again.');
  }

  try {
    const results = await runCheck(d.domain, createDohResolver(), selector ? { selector } : {});
    if (!results.exists) return error(404, 'not_found', 'We could not find that domain in DNS.');
    const report = buildReport(results);
    const model = env.AI_MODEL || DEFAULT_AI_MODEL;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), AI_TIMEOUT_MS);
    });
    const out = (await Promise.race([env.AI.run(model, { messages: buildMessages(report), max_tokens: 700, temperature: 0.2 }), timeout])) as { response?: unknown } | null;
    if (timer !== undefined) clearTimeout(timer);
    const text = cleanOutput(out?.response);
    if (!text) return error(502, 'ai_failed', 'The detailed explanation is not available right now.');
    return json({ explanation: text, model, grade: report.grade, score: report.score });
  } catch {
    return error(502, 'ai_failed', 'The detailed explanation is not available right now.');
  }
};

export const onRequest: PagesFunction<Env> = async () => error(405, 'method_not_allowed', 'Use POST.', { allow: 'POST' });

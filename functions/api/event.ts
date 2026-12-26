/**
 * POST /api/event  { event, value? }
 *
 * Write-only, owner-only analytics. Accepts a fixed allowlist of events and
 * values, writes them to Workers Analytics Engine, and returns 204. Nothing
 * about the domain or its records is accepted; no IP, user agent or
 * identifier is written. Honors Global Privacy Control and Do Not Track.
 */
import type { Env } from '../_lib/env';
import { rateLimit } from '../_lib/rateLimit';
import { error, readJson, sameOrigin } from '../_lib/responses';

export const EVENT_ALLOWLIST: Readonly<Record<string, ReadonlySet<string> | null>> = {
  check_run: null,
  grade_bucket: new Set(['A', 'B', 'C', 'D', 'F']),
  record_copied: new Set(['TXT', 'MX', 'CNAME']),
  ai_explain_used: null,
};

export function parseEvent(body: unknown): { event: string; value: string } | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  const keys = Object.keys(body);
  if (keys.some((k) => k !== 'event' && k !== 'value')) return null;
  const { event, value } = body as { event?: unknown; value?: unknown };
  if (typeof event !== 'string' || !Object.hasOwn(EVENT_ALLOWLIST, event)) return null;
  const allowed = EVENT_ALLOWLIST[event];
  if (allowed === null) return value === undefined ? { event, value: '' } : null;
  if (typeof value !== 'string' || !allowed?.has(value)) return null;
  return { event, value };
}

export function optedOut(request: Request): boolean {
  return request.headers.get('sec-gpc') === '1' || request.headers.get('dnt') === '1';
}

const NO_CONTENT = () => new Response(null, { status: 204, headers: { 'cache-control': 'no-store' } });

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  if (!sameOrigin(request)) return error(403, 'forbidden', 'Cross-site requests are not allowed.');
  if (optedOut(request)) return NO_CONTENT();
  const parsed = parseEvent(await readJson(request, 256));
  if (!parsed) return error(400, 'bad_event', 'Unknown event.');
  if (!env.ANALYTICS) return NO_CONTENT();
  if (!(await rateLimit(request, env, { bucket: 'event', perMinute: 60 }))) return NO_CONTENT();
  try {
    env.ANALYTICS.writeDataPoint({ blobs: [parsed.event, parsed.value], doubles: [1], indexes: [parsed.event] });
  } catch {
    // Analytics must never break the tool.
  }
  return NO_CONTENT();
};

export const onRequest: PagesFunction<Env> = async () => error(405, 'method_not_allowed', 'Use POST.', { allow: 'POST' });

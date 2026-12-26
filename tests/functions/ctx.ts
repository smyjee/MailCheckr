import type { Env } from '../../functions/_lib/env';

type Handler = PagesFunction<Env>;

export function call(handler: Handler, request: Request, env: Env = {}): Promise<Response> {
  const ctx = { request, env, params: {}, data: {}, functionPath: '', waitUntil: () => {}, passThroughOnException: () => {}, next: async () => new Response(null, { status: 404 }) };
  return Promise.resolve(handler(ctx as unknown as Parameters<Handler>[0]));
}

let ipCounter = 0;
/** Each test gets a fresh client IP so in-memory rate limits do not leak between tests. */
export function freshIp(): string {
  ipCounter++;
  return `198.51.100.${ipCounter % 250}`;
}

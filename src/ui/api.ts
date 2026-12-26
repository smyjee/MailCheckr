import type { Report } from '../core/report';

export class ApiError extends Error {
  constructor(
    message: string,
    readonly code: string,
  ) {
    super(message);
  }
}

async function errorFrom(res: Response): Promise<ApiError> {
  try {
    const body = (await res.json()) as { error?: { code?: string; message?: string } };
    if (body.error?.message) return new ApiError(body.error.message, body.error.code ?? 'error');
  } catch {
    /* not JSON */
  }
  return new ApiError(res.status === 429 ? 'Too many checks. Please wait a minute and try again.' : 'Something went wrong. Please try again.', 'error');
}

export async function fetchReport(domain: string, selector: string | undefined, signal: AbortSignal): Promise<Report> {
  const qs = new URLSearchParams({ domain });
  if (selector) qs.set('selector', selector);
  const res = await fetch(`/api/check?${qs.toString()}`, { signal, headers: { accept: 'application/json' }, credentials: 'same-origin' });
  if (!res.ok) throw await errorFrom(res);
  return (await res.json()) as Report;
}

export async function fetchExplanation(domain: string, selector: string | undefined, turnstileToken: string): Promise<string> {
  const res = await fetch('/api/explain', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({ domain, ...(selector ? { selector } : {}), turnstileToken }),
  });
  if (!res.ok) throw await errorFrom(res);
  const body = (await res.json()) as { explanation?: unknown };
  if (typeof body.explanation !== 'string') throw new ApiError('No explanation was returned.', 'ai_failed');
  return body.explanation;
}

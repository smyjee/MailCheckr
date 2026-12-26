import { beforeEach, describe, expect, it, vi } from 'vitest';
import { EVENT_ALLOWLIST, onRequestPost, parseEvent } from '../../functions/api/event';
import { resetMemoryLimiter } from '../../functions/_lib/rateLimit';
import { call, freshIp } from './ctx';

const ORIGIN = 'https://mailcheckr.test';
const post = (body: unknown, headers: Record<string, string> = {}) =>
  new Request(`${ORIGIN}/api/event`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: ORIGIN, 'cf-connecting-ip': freshIp(), ...headers },
    body: JSON.stringify(body),
  });

beforeEach(() => resetMemoryLimiter());

describe('event allowlist', () => {
  it('has exactly the four documented events', () => {
    expect(Object.keys(EVENT_ALLOWLIST).sort()).toEqual(['ai_explain_used', 'check_run', 'grade_bucket', 'record_copied']);
  });

  it('accepts only allowlisted events and values', () => {
    expect(parseEvent({ event: 'check_run' })).toEqual({ event: 'check_run', value: '' });
    expect(parseEvent({ event: 'grade_bucket', value: 'B' })).toEqual({ event: 'grade_bucket', value: 'B' });
    expect(parseEvent({ event: 'record_copied', value: 'TXT' })).toEqual({ event: 'record_copied', value: 'TXT' });
    for (const bad of [
      { event: 'grade_bucket', value: 'Z' },
      { event: 'grade_bucket' },
      { event: 'check_run', value: 'example.com' },
      { event: 'check_run', domain: 'example.com' },
      { event: 'record_copied', value: 'v=spf1 -all' },
      { event: 'page_view' },
      { event: '__proto__' },
      { event: 'toString' },
      [],
      null,
      'check_run',
    ]) {
      expect(parseEvent(bad), JSON.stringify(bad)).toBeNull();
    }
  });
});

describe('POST /api/event', () => {
  const ae = () => {
    const writeDataPoint = vi.fn();
    return { env: { ANALYTICS: { writeDataPoint } as unknown as AnalyticsEngineDataset }, writeDataPoint };
  };

  it('writes only the event name and allowlisted value', async () => {
    const { env, writeDataPoint } = ae();
    const res = await call(onRequestPost, post({ event: 'grade_bucket', value: 'A' }), env);
    expect(res.status).toBe(204);
    expect(writeDataPoint).toHaveBeenCalledWith({ blobs: ['grade_bucket', 'A'], doubles: [1], indexes: ['grade_bucket'] });
  });

  it('honors Global Privacy Control and Do Not Track', async () => {
    const { env, writeDataPoint } = ae();
    expect((await call(onRequestPost, post({ event: 'check_run' }, { 'sec-gpc': '1' }), env)).status).toBe(204);
    expect((await call(onRequestPost, post({ event: 'check_run' }, { dnt: '1' }), env)).status).toBe(204);
    expect(writeDataPoint).not.toHaveBeenCalled();
  });

  it('rejects unknown events and cross-site posts', async () => {
    const { env, writeDataPoint } = ae();
    expect((await call(onRequestPost, post({ event: 'check_run', value: 'fixture.com' }), env)).status).toBe(400);
    expect((await call(onRequestPost, post({ event: 'check_run' }, { origin: 'https://evil.test' }), env)).status).toBe(403);
    expect(writeDataPoint).not.toHaveBeenCalled();
  });

  it('is a no-op without the binding', async () => {
    expect((await call(onRequestPost, post({ event: 'check_run' }), {})).status).toBe(204);
  });
});

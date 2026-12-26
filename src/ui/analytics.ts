/**
 * Owner-only, privacy-respecting analytics.
 * - The Cloudflare Web Analytics beacon loads only if a token was set at
 *   build time AND the browser sends neither Global Privacy Control nor DNT.
 * - Events are a fixed allowlist with no domain or record data.
 */
import { config } from './config';

export type EventName = 'check_run' | 'grade_bucket' | 'record_copied' | 'ai_explain_used';

export function optedOut(nav: Navigator & { globalPrivacyControl?: boolean } = navigator): boolean {
  const w = window as Window & { doNotTrack?: string };
  return nav.globalPrivacyControl === true || nav.doNotTrack === '1' || w.doNotTrack === '1';
}

export function initBeacon(): void {
  if (!config.beaconToken || optedOut()) return;
  const s = document.createElement('script');
  s.defer = true;
  s.src = 'https://static.cloudflareinsights.com/beacon.min.js';
  s.setAttribute('data-cf-beacon', JSON.stringify({ token: config.beaconToken, spa: false }));
  document.head.appendChild(s);
}

export function track(event: EventName, value?: 'A' | 'B' | 'C' | 'D' | 'F' | 'TXT' | 'MX' | 'CNAME'): void {
  if (!config.eventsEnabled || optedOut()) return;
  const body = JSON.stringify(value === undefined ? { event } : { event, value });
  void fetch('/api/event', { method: 'POST', headers: { 'content-type': 'application/json' }, body, keepalive: true, credentials: 'same-origin' }).catch(() => {});
}

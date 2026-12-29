/**
 * Owner-only, privacy-respecting visit counts. The Cloudflare Web Analytics
 * beacon loads only if a token was set at build time AND the browser sends
 * neither Global Privacy Control nor Do Not Track. It is cookieless and never
 * sees the domain being checked: the domain is never put in the page URL.
 */
import { config } from './config';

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

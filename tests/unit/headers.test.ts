import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const root = (p: string) => fileURLToPath(new URL(`../../${p}`, import.meta.url).href);
const headersFile = readFileSync(root('public/_headers'), 'utf8');

function headersFor(path: string): Record<string, string> {
  const out: Record<string, string> = {};
  let current: string | null = null;
  for (const raw of headersFile.split('\n')) {
    if (raw.startsWith('#') || raw.trim() === '') continue;
    if (!raw.startsWith(' ')) {
      current = raw.trim();
      continue;
    }
    if (current === path) {
      const i = raw.indexOf(':');
      out[raw.slice(0, i).trim().toLowerCase()] = raw.slice(i + 1).trim();
    }
  }
  return out;
}

describe('security headers (public/_headers)', () => {
  const h = headersFor('/*');
  const csp = Object.fromEntries(
    h['content-security-policy']!.split(';').map((d) => {
      const [name, ...values] = d.trim().split(/\s+/);
      return [name, values];
    }),
  );

  it('has a strict CSP with no inline scripts and only the allowed third parties', () => {
    expect(csp['default-src']).toEqual(["'self'"]);
    expect(csp['script-src']).toEqual(["'self'", 'https://static.cloudflareinsights.com']);
    // The browser may talk only to us, Cloudflare DoH and the optional analytics endpoint.
    expect(csp['connect-src']).toEqual(["'self'", 'https://cloudflare-dns.com', 'https://cloudflareinsights.com']);
    expect(csp['frame-src']).toEqual(["'none'"]);
    expect(h['content-security-policy']).not.toMatch(/unsafe-inline|unsafe-eval|\*/);
    expect(csp['frame-ancestors']).toEqual(["'none'"]);
    expect(csp['object-src']).toEqual(["'none'"]);
    expect(csp['base-uri']).toEqual(["'none'"]);
  });

  it('sets HSTS, nosniff, referrer and permissions policies', () => {
    expect(h['strict-transport-security']).toMatch(/max-age=\d{8}/);
    expect(h['x-content-type-options']).toBe('nosniff');
    expect(h['referrer-policy']).toBe('no-referrer');
    expect(h['permissions-policy']).toMatch(/camera=\(\)/);
  });

  it('deploys as static assets only, with request logging off', () => {
    const jsonc = readFileSync(root('wrangler.jsonc'), 'utf8').replace(/^\s*\/\/.*$/gm, '');
    const cfg = JSON.parse(jsonc) as { main?: string; assets: { directory: string }; observability: { enabled: boolean } };
    expect(cfg.main).toBeUndefined(); // no Worker script
    expect(cfg.assets.directory).toBe('./dist');
    expect(cfg.observability.enabled).toBe(false);
    expect(existsSync(root('functions'))).toBe(false);
  });

  it('pages contain no inline scripts or inline event handlers', () => {
    for (const page of ['index.html', 'privacy.html', '404.html']) {
      const html = readFileSync(root(page), 'utf8');
      for (const tag of html.match(/<script\b[^>]*>/g) ?? []) expect(tag, page).toMatch(/\ssrc=/);
      expect(html).not.toMatch(/\son[a-z]+=/i);
      expect(html).not.toMatch(/\sstyle=/i);
    }
  });

  it('UI code never uses HTML sinks', () => {
    const dir = root('src/ui');
    for (const f of readdirSync(dir)) {
      const code = readFileSync(`${dir}/${f}`, 'utf8');
      expect(code, f).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
    }
  });
});

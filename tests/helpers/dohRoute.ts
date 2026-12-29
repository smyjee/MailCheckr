/** Playwright helper: answer the browser's Cloudflare DoH requests from fixtures. */
import type { Page } from '@playwright/test';
import { loadFixture } from './fixtureFetch';

export async function routeDoh(page: Page, ...fixtures: string[]): Promise<string[]> {
  const all: Record<string, unknown> = Object.assign({}, ...fixtures.map(loadFixture));
  const urls: string[] = [];
  await page.route('https://cloudflare-dns.com/**', (route) => {
    const url = new URL(route.request().url());
    urls.push(url.toString());
    const body = all[`${url.searchParams.get('type')} ${url.searchParams.get('name')}`] ?? { Status: 3, AD: false };
    return route.fulfill({
      status: 200,
      contentType: 'application/dns-json',
      headers: { 'access-control-allow-origin': '*' },
      body: JSON.stringify(body),
    });
  });
  return urls;
}

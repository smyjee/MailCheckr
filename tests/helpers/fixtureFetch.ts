/**
 * A fetch stub backed by recorded-shape DoH JSON fixtures. No network.
 * Unknown questions answer NXDOMAIN, like a real resolver would for names
 * that do not exist.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export type Fixture = Record<string, unknown>;

export function loadFixture(name: string): Fixture {
  const path = fileURLToPath(new URL(`../fixtures/doh/${name}.json`, import.meta.url).href);
  return JSON.parse(readFileSync(path, 'utf8')) as Fixture;
}

export interface FixtureFetch {
  fetch: typeof fetch;
  urls: string[];
}

export function fixtureFetch(...fixtures: Fixture[]): FixtureFetch {
  const all: Fixture = Object.assign({}, ...fixtures);
  const urls: string[] = [];
  const stub = (async (input: RequestInfo | URL) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
    urls.push(url.toString());
    const key = `${url.searchParams.get('type')} ${url.searchParams.get('name')}`;
    const body = all[key] ?? { Status: 3, AD: false, Question: [] };
    return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/dns-json' } });
  }) as typeof fetch;
  return { fetch: stub, urls };
}

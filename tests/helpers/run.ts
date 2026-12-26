import { runCheck } from '../../src/core/check';
import { buildReport } from '../../src/core/report';
import { createDohResolver } from '../../src/dns/doh';
import { fixtureFetch, loadFixture } from './fixtureFetch';

export async function checkFixture(fixture: string, domain: string, selector?: string) {
  const ff = fixtureFetch(loadFixture(fixture));
  const resolver = createDohResolver({ fetch: ff.fetch });
  const results = await runCheck(domain, resolver, selector ? { selector } : {});
  return { results, report: buildReport(results, new Date('2026-12-01T00:00:00Z')), urls: ff.urls };
}

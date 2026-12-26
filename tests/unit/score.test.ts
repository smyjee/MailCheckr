import { describe, expect, it } from 'vitest';
import { GRADE_THRESHOLDS, WEIGHTS, gradeFor } from '../../src/core/score';
import { checkFixture } from '../helpers/run';

const pts = (report: Awaited<ReturnType<typeof checkFixture>>['report'], area: string) => report.breakdown.find((l) => l.area === area)?.points;

describe('weights and grades', () => {
  it('weights add up to 100', () => {
    expect(Object.values(WEIGHTS).reduce((a, b) => a + b, 0)).toBe(100);
  });
  it('maps scores to grades', () => {
    expect(GRADE_THRESHOLDS.map(([g]) => g)).toEqual(['A', 'B', 'C', 'D', 'F']);
    expect([100, 90, 89, 80, 79, 65, 64, 50, 49, 0].map(gradeFor)).toEqual(['A', 'A', 'B', 'B', 'C', 'C', 'D', 'D', 'F', 'F']);
  });
});

describe('scoring fixture profiles', () => {
  it('a well-configured domain scores 100 / A', async () => {
    const { report } = await checkFixture('good', 'fixture-good.com');
    expect(report.score).toBe(100);
    expect(report.grade).toBe('A');
    expect(report.cap).toBeUndefined();
    expect(report.breakdown.every((l) => l.points === l.max)).toBe(true);
  });

  it('monitor-only DMARC with a 1024-bit key lands at D', async () => {
    const { report } = await checkFixture('weak', 'fixture-weak.com');
    // SPF: 10 + 12 (~all) + 3 + 0 (ptr) = 25; DMARC: 8 + 0 + 3 = 11; DKIM 1024 = 12; MX 5; extras 0
    expect(pts(report, 'spf')).toBe(25);
    expect(pts(report, 'dmarc')).toBe(11);
    expect(pts(report, 'dkim')).toBe(12);
    expect(report.score).toBe(53);
    expect(report.grade).toBe('D');
  });

  it('a badly configured domain gets an F with a transparent breakdown', async () => {
    const { report } = await checkFixture('bad', 'fixture-bad.com');
    expect(pts(report, 'spf')).toBe(0);
    expect(pts(report, 'dmarc')).toBe(0);
    expect(pts(report, 'dkim')).toBe(5);
    expect(report.score).toBe(10);
    expect(report.grade).toBe('F');
  });

  it('SPF over the lookup limit loses most SPF points; pct scales DMARC', async () => {
    const { report } = await checkFixture('toomany', 'fixture-toomany.com');
    expect(pts(report, 'spf')).toBe(5);
    // quarantine at pct=50: 8 + 12*0.5 = 14, + rua 4 + sp 3
    expect(pts(report, 'dmarc')).toBe(21);
    expect(pts(report, 'dkim')).toBe(4); // 512-bit
  });

  it('a locked-down parked domain scores an A without DKIM or extras', async () => {
    const { report } = await checkFixture('parked', 'fixture-parked.com');
    expect(report.meta.nonSending).toBe(true);
    expect(pts(report, 'dkim')).toBe(20);
    expect(report.grade).toBe('A');
    expect(report.score).toBe(96); // no rua
  });

  it('duplicate DMARC records score zero', async () => {
    const { report } = await checkFixture('edge', 'fixture-edge.com');
    expect(pts(report, 'dmarc')).toBe(0);
    expect(report.grade).toBe('F');
  });

  it('caps an otherwise strong domain at 64 when DMARC is not enforced', async () => {
    const { results } = await checkFixture('good', 'fixture-good.com');
    results.dmarc.parsed!.p = 'none';
    const { scoreResults } = await import('../../src/core/score');
    const s = scoreResults(results);
    expect(s.lines.reduce((a, l) => a + l.points, 0)).toBeGreaterThan(64);
    expect(s.score).toBe(64);
    expect(s.grade).toBe('D');
    expect(s.cap?.reason).toMatch(/quarantine or reject/);
  });

  it('applies the +all cap even with otherwise good records', async () => {
    const { results } = await checkFixture('good', 'fixture-good.com');
    results.spf.effectiveAll = '+';
    const { scoreResults } = await import('../../src/core/score');
    const s = scoreResults(results);
    expect(s.score).toBeLessThanOrEqual(49);
    expect(s.cap?.limit).toBe(49);
  });

  it('every breakdown line explains itself', async () => {
    for (const [f, d] of [
      ['good', 'fixture-good.com'],
      ['bad', 'fixture-bad.com'],
      ['parked', 'fixture-parked.com'],
    ] as const) {
      const { report } = await checkFixture(f, d);
      for (const l of report.breakdown) {
        expect(l.reason.length).toBeGreaterThan(5);
        expect(l.points).toBeLessThanOrEqual(l.max);
      }
      expect(report.breakdown.reduce((a, l) => a + l.points, 0)).toBeGreaterThanOrEqual(report.score);
    }
  });
});

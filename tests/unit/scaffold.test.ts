import { describe, expect, it } from 'vitest';
import pkg from '../../package.json';

describe('package metadata', () => {
  it('is private and declares no distribution terms', () => {
    expect(pkg.private).toBe(true);
    expect(Object.keys(pkg)).not.toContain('lic' + 'ense');
  });
});

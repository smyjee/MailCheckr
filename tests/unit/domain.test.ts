import { describe, expect, it } from 'vitest';
import { validateDomain, validateSelector } from '../../src/core/domain';

const ok = (input: string) => {
  const r = validateDomain(input);
  if (!r.ok) throw new Error(`expected ok for ${input}: ${r.reason}`);
  return r.domain;
};
const rejected = (input: unknown) => validateDomain(input).ok === false;

describe('validateDomain', () => {
  it('accepts and normalizes ordinary domains', () => {
    expect(ok('example.com')).toBe('example.com');
    expect(ok('  Mail.Example.CO.UK. ')).toBe('mail.example.co.uk');
    expect(ok('my-shop.io')).toBe('my-shop.io');
  });

  it('extracts the host from pasted URLs and email addresses', () => {
    expect(ok('https://www.example.com/contact?x=1')).toBe('www.example.com');
    expect(ok('owner@example.org')).toBe('example.org');
  });

  it('converts IDN to punycode', () => {
    expect(ok('bücher.de')).toBe('xn--bcher-kva.de');
    expect(ok('BÜCHER.de')).toBe('xn--bcher-kva.de');
    expect(ok('例え.jp')).toBe('xn--r8jz45g.jp');
    expect(ok('xn--bcher-kva.de')).toBe('xn--bcher-kva.de');
  });

  it('rejects IP addresses in every spelling', () => {
    for (const ip of ['1.2.3.4', '127.0.0.1', '0x7f.1', '127.1', '2130706433', '[::1]', '::1', '2001:db8::1', '010.0.0.1']) {
      expect(rejected(ip), ip).toBe(true);
    }
  });

  it('rejects localhost, single labels and reserved suffixes', () => {
    for (const d of [
      'localhost',
      'foo.localhost',
      'printer.local',
      'db.internal',
      '1.0.0.127.in-addr.arpa',
      'router.home.arpa',
      'nas.lan',
      'site.test',
      'site.example',
      'x.invalid',
      'hidden.onion',
      'intranet',
      'com',
    ]) {
      expect(rejected(d), d).toBe(true);
    }
  });

  it('rejects ports, paths with credentials and odd characters', () => {
    for (const d of ['example.com:8080', 'exa mple.com', 'exa_mple.com', 'example..com', '-example.com', 'example-.com', 'ex*ample.com', 'example.com%2f', 'a@b@c.com', '']) {
      expect(rejected(d), d).toBe(true);
    }
  });

  it('rejects non-strings', () => {
    expect(rejected(undefined)).toBe(true);
    expect(rejected(42)).toBe(true);
    expect(rejected({})).toBe(true);
  });

  it('enforces label and total length limits', () => {
    expect(ok(`${'a'.repeat(63)}.com`)).toHaveLength(67);
    expect(rejected(`${'a'.repeat(64)}.com`)).toBe(true);
    const label = 'a'.repeat(63);
    const long = [label, label, label, 'a'.repeat(57), 'com'].join('.'); // 253
    expect(long).toHaveLength(253);
    expect(ok(long)).toBe(long);
    expect(rejected(`a${long}`)).toBe(true);
    expect(rejected('x'.repeat(5000))).toBe(true);
  });

  it('rejects numeric or malformed TLDs', () => {
    expect(rejected('example.123')).toBe(true);
    expect(rejected('example.c')).toBe(true);
  });
});

describe('validateSelector', () => {
  it('accepts plain and dotted selectors', () => {
    expect(validateSelector('s1')).toEqual({ ok: true, selector: 's1' });
    expect(validateSelector('Google')).toEqual({ ok: true, selector: 'google' });
    expect(validateSelector('20230601.pm')).toEqual({ ok: true, selector: '20230601.pm' });
    expect(validateSelector('k_1')).toEqual({ ok: true, selector: 'k_1' });
  });

  it('strips a pasted _domainkey suffix', () => {
    expect(validateSelector('selector1._domainkey.example.com')).toEqual({ ok: true, selector: 'selector1' });
  });

  it('rejects junk', () => {
    for (const s of ['', ' ', 'a/b', 'a b', '../x', 'a.b.c.d', 'x'.repeat(64), '<script>', 'a..b']) {
      expect(validateSelector(s).ok, s).toBe(false);
    }
    expect(validateSelector(null).ok).toBe(false);
  });
});

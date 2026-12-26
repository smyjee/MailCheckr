import { describe, expect, it } from 'vitest';
import { isDkimRecord, parseDkim, rsaModulusBits } from '../../src/core/dkim';
import { COMMON_DKIM_SELECTORS, MAX_DKIM_SELECTORS } from '../../src/core/selectors';
import { validateSelector } from '../../src/core/domain';
import { parseTxtData } from '../../src/dns/doh';
import { loadFixture } from '../helpers/fixtureFetch';

const txt = (fixture: string, name: string): string => {
  const f = loadFixture(fixture)[`TXT ${name}`] as { Answer: Array<{ type: number; data: string }> };
  return parseTxtData(f.Answer.filter((a) => a.type === 16)[0]!.data);
};

describe('DKIM key parsing', () => {
  it('reads a 2048-bit RSA key split across TXT strings', () => {
    const k = parseDkim('google', txt('good', 'google._domainkey.fixture-good.com'));
    expect(k).toMatchObject({ keyType: 'rsa', bits: 2048, strength: 'strong', revoked: false });
    expect(k.errors).toEqual([]);
  });

  it('rates a 1024-bit key as OK and a 512-bit key as weak', () => {
    expect(parseDkim('selector1', txt('weak', 'selector1._domainkey.fixture-weak.com'))).toMatchObject({ bits: 1024, strength: 'ok' });
    expect(parseDkim('s1', txt('toomany', 's1._domainkey.fixture-toomany.com'))).toMatchObject({ bits: 512, strength: 'weak' });
  });

  it('detects revoked keys (empty p=)', () => {
    expect(parseDkim('k1', txt('edge', 'k1._domainkey.fixture-edge.com'))).toMatchObject({ revoked: true, strength: 'revoked' });
  });

  it('accepts Ed25519 keys', () => {
    expect(parseDkim('k2', txt('edge', 'k2._domainkey.fixture-edge.com'))).toMatchObject({ keyType: 'ed25519', strength: 'strong' });
  });

  it('reports test mode, broken keys and unknown key types', () => {
    expect(parseDkim('x', 'v=DKIM1; t=y; p=').testing).toBe(true);
    expect(parseDkim('x', 'v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA').errors).toHaveLength(1);
    expect(parseDkim('x', 'v=DKIM1; k=dsa; p=AAAA').errors).toHaveLength(1);
    expect(parseDkim('x', 'v=DKIM1; k=rsa').errors).toContain('The record has no p= (public key) tag.');
  });

  it('reads PKCS#1 and rejects garbage', () => {
    // SEQUENCE { INTEGER (0x00 + 0x80...): 1024 bits, INTEGER 65537 }
    const modulus = [0x00, 0x80, ...new Array(127).fill(0x11)];
    const der = [0x30, 0x81, 0x89, 0x02, 0x81, 0x81, ...modulus, 0x02, 0x03, 0x01, 0x00, 0x01];
    const b64 = btoa(String.fromCharCode(...der));
    expect(rsaModulusBits(b64)).toBe(1024);
    expect(rsaModulusBits('not base64!')).toBeNull();
    expect(rsaModulusBits('AAAA')).toBeNull();
  });

  it('recognizes DKIM records', () => {
    expect(isDkimRecord('v=DKIM1; k=rsa; p=abc')).toBe(true);
    expect(isDkimRecord('k=rsa; p=abc')).toBe(true);
    expect(isDkimRecord('v=spf1 -all')).toBe(false);
  });
});

describe('selector list', () => {
  it('is capped, unique and valid', () => {
    expect(COMMON_DKIM_SELECTORS.length).toBeLessThanOrEqual(MAX_DKIM_SELECTORS);
    expect(new Set(COMMON_DKIM_SELECTORS).size).toBe(COMMON_DKIM_SELECTORS.length);
    for (const s of COMMON_DKIM_SELECTORS) expect(validateSelector(s).ok, s).toBe(true);
    for (const s of ['google', 'selector1', 'selector2', 'k1', 'k2', 's1', 's2', 'default', 'dkim', 'mail', 'zoho', 'mandrill', 'smtp']) {
      expect(COMMON_DKIM_SELECTORS).toContain(s);
    }
  });
});

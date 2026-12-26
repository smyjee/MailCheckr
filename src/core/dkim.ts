/** DKIM (RFC 6376) public-key record parsing and key-strength checks. */

export type DkimKeyType = 'rsa' | 'ed25519' | 'unknown';

export interface DkimKey {
  selector: string;
  raw: string;
  keyType: DkimKeyType;
  /** RSA modulus size in bits, when it could be read. */
  bits?: number;
  revoked: boolean;
  testing: boolean;
  strength: 'strong' | 'ok' | 'weak' | 'revoked' | 'unknown';
  errors: string[];
}

export function isDkimRecord(txt: string): boolean {
  const t = txt.trim();
  return /^v\s*=\s*DKIM1\s*(;|$)/i.test(t) || /(^|;)\s*p\s*=/i.test(t);
}

function parseTags(record: string): Record<string, string> {
  const tags: Record<string, string> = {};
  for (const part of record.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const name = part.slice(0, eq).trim().toLowerCase();
    if (!(name in tags)) tags[name] = part.slice(eq + 1).replace(/\s+/g, '');
  }
  return tags;
}

function base64ToBytes(b64: string): Uint8Array | null {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return null;
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

interface Tlv {
  tag: number;
  start: number;
  end: number;
}

function readTlv(buf: Uint8Array, offset: number): Tlv | null {
  if (offset + 2 > buf.length) return null;
  const tag = buf[offset] as number;
  let len = buf[offset + 1] as number;
  let start = offset + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 3 || start + n > buf.length) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | (buf[start + i] as number);
    start += n;
  }
  const end = start + len;
  return end > buf.length ? null : { tag, start, end };
}

function integerBits(buf: Uint8Array, tlv: Tlv): number {
  let i = tlv.start;
  while (i < tlv.end && buf[i] === 0) i++;
  if (i === tlv.end) return 0;
  const first = buf[i] as number;
  return (tlv.end - i - 1) * 8 + (32 - Math.clz32(first));
}

/**
 * Read the RSA modulus length from a DKIM p= value. Accepts the standard
 * SubjectPublicKeyInfo encoding and bare PKCS#1 RSAPublicKey.
 */
export function rsaModulusBits(b64: string): number | null {
  const buf = base64ToBytes(b64);
  if (!buf) return null;
  const outer = readTlv(buf, 0);
  if (!outer || outer.tag !== 0x30) return null;
  const first = readTlv(buf, outer.start);
  if (!first) return null;
  if (first.tag === 0x02) return integerBits(buf, first); // PKCS#1: SEQUENCE { INTEGER n, INTEGER e }
  if (first.tag !== 0x30) return null;
  const bitString = readTlv(buf, first.end); // SPKI: SEQUENCE { AlgorithmIdentifier, BIT STRING }
  if (!bitString || bitString.tag !== 0x03) return null;
  const inner = readTlv(buf, bitString.start + 1); // skip "unused bits" byte
  if (!inner || inner.tag !== 0x30) return null;
  const modulus = readTlv(buf, inner.start);
  if (!modulus || modulus.tag !== 0x02) return null;
  return integerBits(buf, modulus);
}

export function parseDkim(selector: string, record: string): DkimKey {
  const tags = parseTags(record);
  const errors: string[] = [];
  const k = (tags.k ?? 'rsa').toLowerCase();
  const keyType: DkimKeyType = k === 'rsa' ? 'rsa' : k === 'ed25519' ? 'ed25519' : 'unknown';
  const p = tags.p;
  const testing = (tags.t ?? '').toLowerCase().split(':').includes('y');
  const key: DkimKey = { selector, raw: record, keyType, revoked: false, testing, strength: 'unknown', errors };

  if (tags.v !== undefined && tags.v !== 'DKIM1') errors.push(`v=${tags.v} should be v=DKIM1.`);
  if (p === undefined) {
    errors.push('The record has no p= (public key) tag.');
    return key;
  }
  if (p === '') {
    key.revoked = true;
    key.strength = 'revoked';
    return key;
  }
  if (keyType === 'rsa') {
    const bits = rsaModulusBits(p);
    if (bits === null) {
      errors.push('The public key could not be read. It may be truncated or split incorrectly.');
      return key;
    }
    key.bits = bits;
    key.strength = bits >= 2048 ? 'strong' : bits >= 1024 ? 'ok' : 'weak';
  } else if (keyType === 'ed25519') {
    const bytes = base64ToBytes(p);
    if (!bytes || bytes.length !== 32) errors.push('The Ed25519 key should be 32 bytes.');
    else key.strength = 'strong';
  } else {
    errors.push(`Key type k=${k} is not a standard DKIM key type.`);
  }
  return key;
}

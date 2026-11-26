/**
 * Native WebCrypto & encoding utilities.
 * Runs 100% on-device using standard browser / Node WebCrypto APIs.
 */

export function getWebCrypto(): Crypto {
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    return globalThis.crypto;
  }
  throw new Error('WebCrypto API (crypto.subtle) is unavailable in this environment.');
}

/**
 * Unbiased CSPRNG integer in [0, maxExclusive) using rejection sampling.
 */
export function randomInt(maxExclusive: number): number {
  if (!Number.isInteger(maxExclusive) || maxExclusive <= 0 || maxExclusive > 0xffffffff) {
    throw new RangeError(`Invalid maxExclusive: ${maxExclusive}`);
  }
  const cryptoApi = getWebCrypto();
  const limit = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
  const buf = new Uint32Array(1);
  while (true) {
    cryptoApi.getRandomValues(buf);
    const val = buf[0];
    if (val < limit) {
      return val % maxExclusive;
    }
  }
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(new ArrayBuffer(length));
  getWebCrypto().getRandomValues(bytes);
  return bytes;
}

export function randomId(prefix = 'id'): string {
  const bytes = randomBytes(8);
  return `${prefix}_${bytesToHex(bytes).toLowerCase()}`;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out.toUpperCase();
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function utf8ToBytes(str: string): Uint8Array<ArrayBuffer> {
  const encoded = new TextEncoder().encode(str);
  const copy = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  copy.set(encoded);
  return copy;
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return new TextDecoder().decode(bytes);
}

export function toArrayBufferBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

export async function sha1HexUpper(input: string): Promise<string> {
  const cryptoApi = getWebCrypto();
  const digest = await cryptoApi.subtle.digest('SHA-1', utf8ToBytes(input));
  return bytesToHex(new Uint8Array(digest));
}

export async function sha256Hex(input: string): Promise<string> {
  const cryptoApi = getWebCrypto();
  const digest = await cryptoApi.subtle.digest('SHA-256', utf8ToBytes(input));
  return bytesToHex(new Uint8Array(digest));
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function decodeBase32(input: string): Uint8Array {
  const cleaned = input.toUpperCase().replace(/[\s\-=]/g, '');
  if (!cleaned) {
    throw new Error('Base32 secret is empty.');
  }

  let bits = 0;
  let value = 0;
  const output: number[] = [];

  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i];
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character: "${ch}"`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return new Uint8Array(output);
}

export function isValidBase32(input: string): boolean {
  try {
    const bytes = decodeBase32(input);
    return bytes.length >= 10;
  } catch {
    return false;
  }
}

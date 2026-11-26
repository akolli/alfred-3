import { decodeBase32, getWebCrypto, toArrayBufferBytes } from './cryptoUtils';

export type TotpAlgorithm = 'SHA-1' | 'SHA-256' | 'SHA-512';

export interface TotpParams {
  secret: string;
  digits?: number;
  period?: number;
  algorithm?: TotpAlgorithm;
  issuer?: string;
  accountName?: string;
}

export interface TotpCodeResult {
  code: string;
  remainingSeconds: number;
  period: number;
}

/**
 * Parses either a raw Base32 secret or an `otpauth://totp/...` URI into normalized TOTP parameters.
 */
export function parseTotpInput(rawInput: string): TotpParams {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Enter a Base32 TOTP secret or otpauth:// URI.');
  }

  if (trimmed.toLowerCase().startsWith('otpauth://')) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error('Malformed otpauth:// URI.');
    }

    if (parsed.hostname.toLowerCase() !== 'totp') {
      throw new Error('Only otpauth://totp/ URIs are supported.');
    }

    const secret = parsed.searchParams.get('secret')?.trim();
    if (!secret) {
      throw new Error('otpauth:// URI is missing the secret parameter.');
    }
    // Validate base32
    decodeBase32(secret);

    const digitsRaw = Number(parsed.searchParams.get('digits') ?? '6');
    const periodRaw = Number(parsed.searchParams.get('period') ?? '30');
    const algParam = (parsed.searchParams.get('algorithm') ?? 'SHA1').toUpperCase();

    let algorithm: TotpAlgorithm = 'SHA-1';
    if (algParam === 'SHA256' || algParam === 'SHA-256') algorithm = 'SHA-256';
    else if (algParam === 'SHA512' || algParam === 'SHA-512') algorithm = 'SHA-512';

    const label = decodeURIComponent(parsed.pathname.replace(/^\//, ''));
    let issuer = parsed.searchParams.get('issuer') ?? undefined;
    let accountName: string | undefined = label || undefined;
    if (label.includes(':')) {
      const [labelIssuer, labelAccount] = label.split(':', 2);
      issuer = issuer || labelIssuer.trim();
      accountName = labelAccount.trim();
    }

    return {
      secret: secret.toUpperCase().replace(/[\s-]/g, ''),
      digits: digitsRaw === 8 ? 8 : 6,
      period: Number.isFinite(periodRaw) && periodRaw > 0 ? Math.floor(periodRaw) : 30,
      algorithm,
      issuer,
      accountName,
    };
  }

  // Raw Base32 secret
  decodeBase32(trimmed);
  return {
    secret: trimmed.toUpperCase().replace(/[\s-]/g, ''),
    digits: 6,
    period: 30,
    algorithm: 'SHA-1',
  };
}

/**
 * Generates an RFC 6238 TOTP code from raw key bytes (for official RFC test vectors and Base32 secrets).
 */
export async function generateTotpFromBytes(
  keyBytes: Uint8Array,
  timestampMs: number = Date.now(),
  options: { digits?: number; period?: number; algorithm?: TotpAlgorithm } = {},
): Promise<TotpCodeResult> {
  const digits = options.digits ?? 6;
  const period = options.period ?? 30;
  const algorithm = options.algorithm ?? 'SHA-1';

  const unixSeconds = Math.floor(timestampMs / 1000);
  const counter = BigInt(Math.floor(unixSeconds / period));
  const remainingSeconds = period - (unixSeconds % period);

  // 8-byte big-endian counter buffer (RFC 4226 / RFC 6238)
  const counterBytes = new Uint8Array(8);
  const view = new DataView(counterBytes.buffer);
  view.setBigUint64(0, counter, false);

  const cryptoApi = getWebCrypto();
  const hmacKey = await cryptoApi.subtle.importKey(
    'raw',
    toArrayBufferBytes(keyBytes),
    { name: 'HMAC', hash: { name: algorithm } },
    false,
    ['sign'],
  );

  const signature = new Uint8Array(await cryptoApi.subtle.sign('HMAC', hmacKey, counterBytes));

  // Dynamic truncation (RFC 4226 section 5.4)
  const offset = signature[signature.length - 1] & 0x0f;
  const binaryCode =
    ((signature[offset] & 0x7f) << 24) |
    ((signature[offset + 1] & 0xff) << 16) |
    ((signature[offset + 2] & 0xff) << 8) |
    (signature[offset + 3] & 0xff);

  const mod = 10 ** digits;
  const code = String(binaryCode % mod).padStart(digits, '0');

  return {
    code,
    remainingSeconds,
    period,
  };
}

/**
 * Generates an RFC 6238 TOTP code from a Base32 secret or otpauth:// URI.
 */
export async function generateTotpCode(
  secretOrUri: string,
  timestampMs: number = Date.now(),
): Promise<TotpCodeResult> {
  const params = parseTotpInput(secretOrUri);
  const keyBytes = decodeBase32(params.secret);
  return generateTotpFromBytes(keyBytes, timestampMs, {
    digits: params.digits,
    period: params.period,
    algorithm: params.algorithm,
  });
}

/**
 * Formats a clean `otpauth://totp/...` URI for Bitwarden / 1Password export.
 */
export function buildOtpAuthUri(params: {
  serviceName: string;
  username: string;
  secretOrUri: string;
}): string {
  const parsed = parseTotpInput(params.secretOrUri);
  const issuer = parsed.issuer || params.serviceName || 'Account';
  const account = parsed.accountName || params.username || 'user';
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  const algParam = parsed.algorithm === 'SHA-256' ? 'SHA256' : parsed.algorithm === 'SHA-512' ? 'SHA512' : 'SHA1';
  const query = new URLSearchParams({
    secret: parsed.secret,
    issuer,
    algorithm: algParam,
    digits: String(parsed.digits ?? 6),
    period: String(parsed.period ?? 30),
  });
  return `otpauth://totp/${label}?${query.toString()}`;
}

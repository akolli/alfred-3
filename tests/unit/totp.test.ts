import { describe, expect, it } from 'vitest';
import {
  buildOtpAuthUri,
  generateTotpCode,
  generateTotpFromBytes,
  parseTotpInput,
} from '../../src/security/totp';
import { utf8ToBytes } from '../../src/security/cryptoUtils';

/**
 * Official RFC 6238 Appendix B test vectors (HMAC-SHA1, 20-byte ASCII seed "12345678901234567890").
 */
describe('RFC 6238 TOTP (WebCrypto HMAC)', () => {
  const rfcSeedSha1 = utf8ToBytes('12345678901234567890');

  const rfcVectors: Array<{ unixSeconds: number; expected8Digit: string }> = [
    { unixSeconds: 59, expected8Digit: '94287082' },
    { unixSeconds: 1111111109, expected8Digit: '07081804' },
    { unixSeconds: 1111111111, expected8Digit: '14050471' },
    { unixSeconds: 1234567890, expected8Digit: '89005924' },
    { unixSeconds: 2000000000, expected8Digit: '69279037' },
    { unixSeconds: 20000000000, expected8Digit: '65353130' },
  ];

  for (const vector of rfcVectors) {
    it(`matches official RFC 6238 SHA-1 vector at T=${vector.unixSeconds}`, async () => {
      const result = await generateTotpFromBytes(rfcSeedSha1, vector.unixSeconds * 1000, {
        digits: 8,
        period: 30,
        algorithm: 'SHA-1',
      });
      expect(result.code).toBe(vector.expected8Digit);
    });
  }

  it('produces exact 6-digit TOTP code for RFC 6238 T=59 (287082) via Base32 secret', async () => {
    // Base32 encoding of "12345678901234567890" is GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    const res = await generateTotpCode('gezd gnbv gy3t qojq gezd gnbv gy3t qojq', 59_000);
    expect(res.code).toBe('287082');
    expect(res.remainingSeconds).toBe(1);
    expect(res.period).toBe(30);
  });

  it('parses otpauth://totp/ URIs and builds clean Bitwarden/1Password URIs', async () => {
    const uri =
      'otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30';
    const parsed = parseTotpInput(uri);
    expect(parsed.secret).toBe('JBSWY3DPEHPK3PXP');
    expect(parsed.issuer).toBe('GitHub');
    expect(parsed.accountName).toBe('alice@example.com');
    expect(parsed.digits).toBe(6);

    const code = await generateTotpCode(uri, 1_700_000_000_000);
    expect(code.code).toMatch(/^\d{6}$/);

    const rebuilt = buildOtpAuthUri({
      serviceName: 'GitHub',
      username: 'alice@example.com',
      secretOrUri: 'JBSWY3DPEHPK3PXP',
    });
    expect(rebuilt).toContain('otpauth://totp/GitHub');
    expect(rebuilt).toContain('secret=JBSWY3DPEHPK3PXP');
  });

  it('rejects invalid Base32 characters', async () => {
    await expect(generateTotpCode('NOT-VALID-BASE32-0189!')).rejects.toThrow();
  });
});

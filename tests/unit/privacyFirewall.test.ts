import { beforeEach, describe, expect, it } from 'vitest';
import { buildAccountRecord, rankAccounts } from '../../src/security/riskEngine';
import {
  assertNoSecretLeakage,
  collectSensitiveCanaries,
  sanitizeAllForConcierge,
  sanitizeForConcierge,
} from '../../src/security/privacyFirewall';
import {
  buildAccountFocusMessage,
  buildAccountSecuredMessage,
  buildTriageIntroMessage,
  respondToUserMessage,
} from '../../src/concierge/engine';
import { checkAccountsAgainstHibp } from '../../src/security/hibp';
import { clearNetworkEvents, getNetworkEvents } from '../../src/security/networkLog';
import { sha1HexUpper } from '../../src/security/cryptoUtils';

const CANARY_PASSWORD = 'CanaryUltraSecretPassword_9941!';
const CANARY_USERNAME = 'canary.topsecret.person@private.test';
const CANARY_TOTP = 'JBSWY3DPEHPK3PXP';
const CANARY_NOTE = 'CANARY_SENSITIVE_RECOVERY_NOTE_7721';

describe('Canary Secret-Leakage Privacy Firewall', () => {
  beforeEach(() => {
    clearNetworkEvents();
  });

  const buildCanaryAccounts = () =>
    rankAccounts([
      buildAccountRecord({
        id: 'canary_1',
        serviceName: 'Chase',
        domain: 'chase.com',
        rawUrl: 'https://secure.chase.com/login?token=CANARY_QUERY_SECRET',
        username: CANARY_USERNAME,
        password: CANARY_PASSWORD,
        totpSecret: CANARY_TOTP,
        notes: CANARY_NOTE,
        source: 'csv',
      }),
      buildAccountRecord({
        id: 'canary_2',
        serviceName: 'Google / Gmail',
        domain: 'google.com',
        rawUrl: 'https://accounts.google.com',
        username: CANARY_USERNAME,
        password: CANARY_PASSWORD,
        source: 'csv',
      }),
    ]);

  it('strips all sensitive fields across sanitizeForConcierge and every concierge engine output', () => {
    const accounts = buildCanaryAccounts();
    const canaries = [...collectSensitiveCanaries(accounts), 'CANARY_QUERY_SECRET'];
    const summaries = sanitizeAllForConcierge(accounts);

    // Direct property check: none of the sensitive keys may exist on SafeAccountSummary
    for (const s of summaries) {
      expect('password' in s).toBe(false);
      expect('username' in s).toBe(false);
      expect('totpSecret' in s).toBe(false);
      expect('notes' in s).toBe(false);
      expect('rawUrl' in s).toBe(false);
    }

    assertNoSecretLeakage(summaries, canaries, 'SafeAccountSummary[]');

    const intro = buildTriageIntroMessage(summaries, summaries[0]);
    const focus = buildAccountFocusMessage(summaries[1]);
    const secured = buildAccountSecuredMessage(summaries[0], 'passkey', summaries[1], 1);
    const replyWhy = respondToUserMessage('Why this account first?', summaries, summaries[0]);
    const replyStatus = respondToUserMessage('progress', summaries, summaries[0]);
    const replyChase = respondToUserMessage('jump to chase', summaries, summaries[0]);

    const allPayloads = [intro, focus, secured, replyWhy, replyStatus, replyChase];
    assertNoSecretLeakage(allPayloads, canaries, 'ConciergeEngine outputs');
  });

  it('throws immediately if a canary secret is ever detected in a payload (plain, URL-encoded, or Base64)', () => {
    const canaries = [CANARY_PASSWORD, CANARY_USERNAME, CANARY_TOTP];

    expect(() =>
      assertNoSecretLeakage({ text: `Oops ${CANARY_PASSWORD}` }, canaries),
    ).toThrow(/PRIVACY FIREWALL VIOLATION/);

    expect(() =>
      assertNoSecretLeakage({ url: `https://evil.test/?u=${encodeURIComponent(CANARY_USERNAME)}` }, canaries),
    ).toThrow(/PRIVACY FIREWALL VIOLATION/);

    expect(() =>
      assertNoSecretLeakage({ blob: btoa(CANARY_TOTP) }, canaries),
    ).toThrow(/PRIVACY FIREWALL VIOLATION/);
  });

  it('HIBP k-anonymity sends ONLY 5-char uppercase SHA-1 prefix + Add-Padding: true and NEVER leaks password or full hash', async () => {
    const accounts = buildCanaryAccounts();
    const fullHash = await sha1HexUpper(CANARY_PASSWORD);
    const expectedPrefix = fullHash.slice(0, 5);
    const expectedSuffix = fullHash.slice(5);

    const capturedRequests: Array<{ url: string; init?: RequestInit }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      capturedRequests.push({ url, init });

      // Simulate padded HIBP range response containing our suffix with 42 breaches + a padded 0 line
      const body = [
        `00000000000000000000000000000000000:0`,
        `${expectedSuffix}:42`,
        `FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0`,
      ].join('\r\n');

      return new Response(body, { status: 200 });
    };

    const result = await checkAccountsAgainstHibp(accounts, { fetchImpl: mockFetch });

    // Both accounts shared the exact same password -> deduplicated to 1 prefix request!
    expect(capturedRequests).toHaveLength(1);
    expect(capturedRequests[0].url).toBe(`https://api.pwnedpasswords.com/range/${expectedPrefix}`);

    const headers = capturedRequests[0].init?.headers as Record<string, string>;
    expect(headers['Add-Padding']).toBe('true');

    // Assert zero secret or full-hash leakage in request URL/headers/body
    const forbidden = [
      CANARY_PASSWORD,
      CANARY_USERNAME,
      CANARY_TOTP,
      CANARY_NOTE,
      fullHash,
      expectedSuffix,
    ];
    assertNoSecretLeakage(capturedRequests, forbidden, 'HIBP outbound request');

    expect(result.prefixesQueried).toBe(1);
    expect(result.breachedAccountsCount).toBe(2);
    expect(result.breachCountsByAccountId['canary_1']).toBe(42);
    expect(result.breachCountsByAccountId['canary_2']).toBe(42);

    // Live Privacy Ledger must record the exact prefix event with secretsTransmitted === 0
    const logged = getNetworkEvents();
    expect(logged).toHaveLength(1);
    expect(logged[0].prefixSent).toBe(expectedPrefix);
    expect(logged[0].secretsTransmitted).toBe(0);
    expect(logged[0].headers['Add-Padding']).toBe('true');
  });

  it('sanitizeForConcierge returns frozen object preventing accidental mutation', () => {
    const accounts = buildCanaryAccounts();
    const safe = sanitizeForConcierge(accounts[0]);
    expect(Object.isFrozen(safe)).toBe(true);
    expect(Object.isFrozen(safe.riskReasons)).toBe(true);
  });
});

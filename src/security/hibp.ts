import type { AccountRecord } from '../types';
import { randomId, sha1HexUpper } from './cryptoUtils';
import { recordNetworkEvent } from './networkLog';

export const HIBP_RANGE_ENDPOINT = 'https://api.pwnedpasswords.com/range/';

export interface HibpCheckProgress {
  completedPrefixes: number;
  totalPrefixes: number;
}

export interface HibpCheckResult {
  breachCountsByAccountId: Record<string, number>;
  prefixesQueried: number;
  breachedAccountsCount: number;
}

/**
 * Parses an HIBP k-anonymity range response (`SUFFIX:COUNT` lines), ignoring padded `0` entries.
 */
export function parseHibpRangeResponse(body: string, expectedSuffixUpper: string): number {
  const lines = body.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx === -1) continue;
    const suffix = trimmed.slice(0, colonIdx).trim().toUpperCase();
    if (suffix === expectedSuffixUpper) {
      const count = Number.parseInt(trimmed.slice(colonIdx + 1).trim(), 10);
      return Number.isFinite(count) && count > 0 ? count : 0;
    }
  }
  return 0;
}

/**
 * Explicit user-triggered k-anonymity breach check.
 * Sends ONLY the 5-character uppercase SHA-1 prefix to `https://api.pwnedpasswords.com/range/{prefix}`
 * with `Add-Padding: true`. Plaintext passwords and full hashes NEVER leave the device.
 */
export async function checkAccountsAgainstHibp(
  accounts: AccountRecord[],
  options: {
    fetchImpl?: typeof fetch;
    onProgress?: (progress: HibpCheckProgress) => void;
  } = {},
): Promise<HibpCheckResult> {
  const fetchFn = options.fetchImpl ?? globalThis.fetch.bind(globalThis);

  const hashByAccount = new Map<string, { prefix: string; suffix: string }>();
  const uniquePrefixes = new Set<string>();

  for (const acc of accounts) {
    if (!acc.hasPassword || !acc.password) continue;
    const fullHash = await sha1HexUpper(acc.password);
    const prefix = fullHash.slice(0, 5);
    const suffix = fullHash.slice(5);
    hashByAccount.set(acc.id, { prefix, suffix });
    uniquePrefixes.add(prefix);
  }

  const prefixList = Array.from(uniquePrefixes);
  const responseBodyByPrefix = new Map<string, string>();
  let completed = 0;

  options.onProgress?.({ completedPrefixes: 0, totalPrefixes: prefixList.length });

  for (const prefix of prefixList) {
    if (!/^[0-9A-F]{5}$/.test(prefix)) {
      throw new Error(`Invalid SHA-1 k-anonymity prefix: ${prefix}`);
    }

    const url = `${HIBP_RANGE_ENDPOINT}${prefix}`;
    const headers: Record<string, string> = {
      'Add-Padding': 'true',
    };

    try {
      const response = await fetchFn(url, {
        method: 'GET',
        headers,
        cache: 'no-store',
        referrerPolicy: 'no-referrer',
      });

      if (!response.ok) {
        recordNetworkEvent({
          id: randomId('net'),
          timestamp: new Date().toISOString(),
          kind: 'hibp-range',
          method: 'GET',
          url,
          headers,
          prefixSent: prefix,
          status: response.status,
          summary: `HIBP range lookup failed (HTTP ${response.status})`,
          secretsTransmitted: 0,
        });
        throw new Error(`HIBP lookup failed with HTTP ${response.status}`);
      }

      const body = await response.text();
      responseBodyByPrefix.set(prefix, body);

      recordNetworkEvent({
        id: randomId('net'),
        timestamp: new Date().toISOString(),
        kind: 'hibp-range',
        method: 'GET',
        url,
        headers,
        prefixSent: prefix,
        status: response.status,
        summary: `k-anonymity prefix ${prefix} checked locally (${body.split(/\r?\n/).filter(Boolean).length} padded suffixes received)`,
        secretsTransmitted: 0,
      });
    } catch (err) {
      if (!(err instanceof Error && err.message.startsWith('HIBP lookup failed'))) {
        recordNetworkEvent({
          id: randomId('net'),
          timestamp: new Date().toISOString(),
          kind: 'hibp-range',
          method: 'GET',
          url,
          headers,
          prefixSent: prefix,
          status: 'error',
          summary: `Network error checking prefix ${prefix}`,
          secretsTransmitted: 0,
        });
      }
      throw err;
    }

    completed++;
    options.onProgress?.({ completedPrefixes: completed, totalPrefixes: prefixList.length });
  }

  const breachCountsByAccountId: Record<string, number> = {};
  let breachedAccountsCount = 0;

  for (const [accountId, { prefix, suffix }] of hashByAccount.entries()) {
    const body = responseBodyByPrefix.get(prefix) ?? '';
    const count = parseHibpRangeResponse(body, suffix);
    breachCountsByAccountId[accountId] = count;
    if (count > 0) breachedAccountsCount++;
  }

  return {
    breachCountsByAccountId,
    prefixesQueried: prefixList.length,
    breachedAccountsCount,
  };
}

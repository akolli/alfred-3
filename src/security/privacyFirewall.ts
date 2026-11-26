import type { AccountRecord, SafeAccountSummary } from '../types';
import { resolvePlaybookForAccount } from './riskEngine';

/**
 * Hard Privacy Boundary:
 * Strips ALL sensitive fields (username, password, totpSecret, notes, rawUrl)
 * before any account object may enter the Alfred concierge layer.
 */
export function sanitizeForConcierge(account: AccountRecord): SafeAccountSummary {
  const playbook = resolvePlaybookForAccount(account);

  return Object.freeze({
    id: account.id,
    serviceName: account.serviceName,
    domain: account.domain,
    category: account.category,
    playbookId: account.playbookId,
    zxcvbnScore: account.zxcvbnScore,
    crackTimeDisplay: account.crackTimeDisplay,
    passwordLength: account.passwordLength,
    hasPassword: account.hasPassword,
    reuseCount: account.reuseCount,
    breachChecked: account.breachChecked,
    breachCount: account.breachCount,
    riskScore: account.riskScore,
    riskTier: account.riskTier,
    riskReasons: Object.freeze([...account.riskReasons]),
    status: account.status,
    mfaConfigured: account.mfaConfigured,
    supportsPasskey: playbook.passkeySupport,
    recommendedMfa: playbook.recommendedMfa,
  });
}

export function sanitizeAllForConcierge(accounts: AccountRecord[]): SafeAccountSummary[] {
  return accounts.map(sanitizeForConcierge);
}

/**
 * Extracts all sensitive canary strings from accounts (passwords, usernames, TOTP secrets, notes)
 * for runtime leakage checks and firewall tests.
 */
export function collectSensitiveCanaries(accounts: AccountRecord[]): string[] {
  const canaries = new Set<string>();
  for (const acc of accounts) {
    if (acc.password && acc.password.length >= 4) canaries.add(acc.password);
    if (acc.username && acc.username.length >= 4) canaries.add(acc.username);
    if (acc.totpSecret && acc.totpSecret.length >= 6) canaries.add(acc.totpSecret);
    if (acc.notes && acc.notes.length >= 6) canaries.add(acc.notes);
  }
  return Array.from(canaries);
}

function encodeBase64Safe(str: string): string {
  try {
    return btoa(str);
  } catch {
    return '';
  }
}

/**
 * Scans any serialized payload (concierge messages, metadata, outbound requests)
 * for plaintext, lowercased, URL-encoded, or Base64-encoded occurrences of known secrets.
 */
export function findLeakedSecrets(payload: unknown, secrets: string[]): string[] {
  const serialized = typeof payload === 'string' ? payload : JSON.stringify(payload ?? '');
  const lowerSerialized = serialized.toLowerCase();
  const leaked: string[] = [];

  for (const secret of secrets) {
    if (!secret) continue;
    const candidates = [
      secret,
      secret.toLowerCase(),
      encodeURIComponent(secret),
      encodeBase64Safe(secret),
    ].filter((c) => c.length >= 4);

    for (const candidate of candidates) {
      if (serialized.includes(candidate) || lowerSerialized.includes(candidate.toLowerCase())) {
        leaked.push(secret);
        break;
      }
    }
  }

  return leaked;
}

/**
 * Throws immediately if any known secret is detected in a payload crossing the privacy boundary.
 */
export function assertNoSecretLeakage(payload: unknown, secrets: string[], context = 'payload'): void {
  const leaked = findLeakedSecrets(payload, secrets);
  if (leaked.length > 0) {
    throw new Error(
      `PRIVACY FIREWALL VIOLATION in ${context}: detected ${leaked.length} leaked secret(s).`,
    );
  }
}

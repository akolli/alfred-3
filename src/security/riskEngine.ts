import zxcvbn from 'zxcvbn';
import type { AccountCategory, AccountRecord, RiskTier, ServicePlaybook } from '../types';
import {
  findPlaybookByAndroidPackage,
  findPlaybookByDomain,
  getFallbackPlaybook,
  getPlaybookById,
} from '../data/playbooks';
import { randomId } from './cryptoUtils';
import type { ParsedCsvAccount } from './csvParser';

const CATEGORY_WEIGHT: Record<AccountCategory, number> = {
  email: 38,     // Master recovery key for all other accounts
  financial: 34, // Banking, brokerage, crypto, payments
  cloud: 22,     // Dev infrastructure, carrier, password vault
  shopping: 14,  // Saved cards & addresses
  work: 14,      // Workspace & documents
  social: 9,     // Identity & entertainment
  other: 6,
};

export interface PasswordStrengthAssessment {
  score: 0 | 1 | 2 | 3 | 4;
  crackTimeDisplay: string;
  feedback?: string;
}

export function assessPasswordStrength(
  password: string,
  userInputs: string[] = [],
): PasswordStrengthAssessment {
  if (!password) {
    return {
      score: 0,
      crackTimeDisplay: 'Not provided',
      feedback: 'No password analyzed yet — generate a fresh 20-character password.',
    };
  }
  const result = zxcvbn(password, userInputs.filter(Boolean));
  const score = Math.min(4, Math.max(0, result.score)) as 0 | 1 | 2 | 3 | 4;
  const crackTimeDisplay = String(
    result.crack_times_display.offline_slow_hashing_1e4_per_second || 'Unknown',
  );
  const feedback =
    result.feedback.warning || result.feedback.suggestions[0] || undefined;

  return { score, crackTimeDisplay, feedback };
}

export function resolvePlaybookForAccount(account: {
  playbookId?: string;
  domain: string;
  serviceName: string;
  androidPackage?: string;
}): ServicePlaybook {
  return (
    getPlaybookById(account.playbookId) ??
    findPlaybookByAndroidPackage(account.androidPackage) ??
    findPlaybookByDomain(account.domain) ??
    getFallbackPlaybook(account.domain, account.serviceName)
  );
}

/**
 * Computes reuse groups and deterministic risk rankings across all accounts.
 * Email & Financial criticality are explicitly prioritized at the top.
 */
export function rankAccounts(accounts: AccountRecord[]): AccountRecord[] {
  // 1. Group identical non-empty passwords strictly on-device in memory
  const passwordBuckets = new Map<string, string[]>();
  for (const acc of accounts) {
    if (acc.status === 'secured') continue;
    if (acc.hasPassword && acc.password.length > 0) {
      const list = passwordBuckets.get(acc.password) ?? [];
      list.push(acc.id);
      passwordBuckets.set(acc.password, list);
    }
  }

  // Assign stable reuse group IDs only to reused passwords (count >= 2)
  const reuseGroupByPassword = new Map<string, { groupId: string; count: number }>();
  let groupIndex = 1;
  for (const [pwd, ids] of passwordBuckets.entries()) {
    if (ids.length >= 2) {
      reuseGroupByPassword.set(pwd, {
        groupId: `reuse_${groupIndex++}`,
        count: ids.length,
      });
    }
  }

  // 2. Score each account
  const scored = accounts.map((acc): AccountRecord => {
    if (acc.status === 'secured') {
      return {
        ...acc,
        reuseGroupId: undefined,
        reuseCount: 1,
        riskScore: 0,
        riskTier: 'secured',
        riskReasons: ['Upgraded and staged in local vault'],
      };
    }

    const reuseInfo =
      acc.hasPassword && acc.password
        ? reuseGroupByPassword.get(acc.password)
        : undefined;
    const reuseCount = reuseInfo ? reuseInfo.count : 1;
    const reuseGroupId = reuseInfo?.groupId;

    const reasons: string[] = [];
    let score = CATEGORY_WEIGHT[acc.category];

    if (acc.category === 'email') {
      reasons.push('Master email account (resets other logins)');
    } else if (acc.category === 'financial') {
      reasons.push('High-impact financial account');
    } else if (acc.category === 'cloud') {
      reasons.push('Core cloud or carrier account');
    }

    if (acc.breachCount > 0) {
      score += 36;
      reasons.unshift(
        `Exposed in ${acc.breachCount.toLocaleString()} known breach${acc.breachCount === 1 ? '' : 'es'}`,
      );
    }

    if (reuseCount >= 3) {
      score += 28;
      reasons.push(`Password reused across ${reuseCount} accounts`);
    } else if (reuseCount === 2) {
      score += 20;
      reasons.push('Password reused on 2 accounts');
    }

    if (acc.hasPassword) {
      if (acc.zxcvbnScore === 0) {
        score += 26;
        reasons.push('Very weak password (0/4)');
      } else if (acc.zxcvbnScore === 1) {
        score += 18;
        reasons.push('Weak password (1/4)');
      } else if (acc.zxcvbnScore === 2) {
        score += 10;
        reasons.push('Fair password (2/4)');
      } else if (acc.zxcvbnScore === 3) {
        score += 3;
      }

      if (acc.passwordLength > 0 && acc.passwordLength < 12) {
        score += 8;
        reasons.push(`Short password (${acc.passwordLength} chars)`);
      }
    } else {
      // Quick-pick or manual account without imported password yet
      score += 14;
      reasons.push('Audit password & enable Passkey / 2FA');
    }

    const clampedScore = Math.min(100, Math.max(1, score));

    let riskTier: RiskTier;
    if (
      clampedScore >= 65 ||
      acc.breachCount > 0 ||
      ((acc.category === 'email' || acc.category === 'financial') &&
        (!acc.hasPassword || acc.zxcvbnScore <= 2 || reuseCount >= 2))
    ) {
      riskTier = 'critical';
    } else if (clampedScore >= 45 || reuseCount >= 2 || (acc.hasPassword && acc.zxcvbnScore <= 1)) {
      riskTier = 'high';
    } else if (clampedScore >= 25) {
      riskTier = 'medium';
    } else {
      riskTier = 'low';
    }

    return {
      ...acc,
      reuseGroupId,
      reuseCount,
      riskScore: clampedScore,
      riskTier,
      riskReasons: reasons.slice(0, 3),
    };
  });

  // 3. Deterministic sort: active accounts before skipped, secured last; highest riskScore first; email/financial tiebreaker
  const statusOrder: Record<AccountRecord['status'], number> = {
    in_progress: 0,
    pending: 1,
    skipped: 2,
    secured: 3,
  };

  return scored.sort((a, b) => {
    const statusDiff = statusOrder[a.status] - statusOrder[b.status];
    if (statusDiff !== 0) return statusDiff;
    if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
    const catDiff = CATEGORY_WEIGHT[b.category] - CATEGORY_WEIGHT[a.category];
    if (catDiff !== 0) return catDiff;
    return a.serviceName.localeCompare(b.serviceName);
  });
}

export function buildAccountRecord(
  input: ParsedCsvAccount & { source: AccountRecord['source']; id?: string },
): AccountRecord {
  const playbook =
    findPlaybookByAndroidPackage(input.androidPackage) ??
    findPlaybookByDomain(input.domain);

  const category: AccountCategory = playbook
    ? playbook.category
    : getFallbackPlaybook(input.domain, input.serviceName).category;

  const hasPassword = input.password.length > 0;
  const strength = assessPasswordStrength(input.password, [
    input.serviceName,
    input.domain,
    input.username,
  ]);

  return {
    id: input.id ?? randomId('acc'),
    serviceName: playbook ? playbook.name : input.serviceName,
    domain: playbook ? playbook.domains[0] : input.domain,
    rawUrl: input.rawUrl || `https://${playbook ? playbook.domains[0] : input.domain}`,
    androidPackage: input.androidPackage,
    username: input.username,
    password: input.password,
    totpSecret: input.totpSecret,
    notes: input.notes,
    source: input.source,
    category,
    playbookId: playbook?.id,
    zxcvbnScore: strength.score,
    crackTimeDisplay: strength.crackTimeDisplay,
    passwordFeedback: strength.feedback,
    passwordLength: input.password.length,
    hasPassword,
    reuseCount: 1,
    breachChecked: false,
    breachCount: 0,
    riskScore: 0,
    riskTier: 'medium',
    riskReasons: [],
    status: 'pending',
  };
}

export function buildAccountFromPlaybook(
  playbook: ServicePlaybook,
  source: 'quick-pick' | 'manual' = 'quick-pick',
): AccountRecord {
  return buildAccountRecord({
    serviceName: playbook.name,
    domain: playbook.domains[0],
    rawUrl: `https://${playbook.domains[0]}`,
    username: '',
    password: '',
    source,
  });
}

import type { ChatMessage, MfaMethod, SafeAccountSummary } from '../types';
import { getFallbackPlaybook, getPlaybookById, findPlaybookByDomain } from '../data/playbooks';
import { randomId } from '../security/cryptoUtils';

/**
 * Concierge Engine — strictly accepts ONLY SafeAccountSummary objects.
 * Zero plaintext passwords, usernames, TOTP secrets, or notes can ever enter this module.
 */

export interface ConciergeReply {
  message: ChatMessage;
  action?:
    | { type: 'focus_account'; accountId: string }
    | { type: 'skip_current' }
    | { type: 'open_breach_check' }
    | { type: 'open_vault' }
    | { type: 'open_privacy_sheet' };
}

function resolveSafePlaybook(acc: SafeAccountSummary) {
  return (
    getPlaybookById(acc.playbookId) ??
    findPlaybookByDomain(acc.domain) ??
    getFallbackPlaybook(acc.domain, acc.serviceName)
  );
}

export function buildTriageIntroMessage(
  summaries: readonly SafeAccountSummary[],
  activeAccount?: SafeAccountSummary,
): ChatMessage {
  const pending = summaries.filter((a) => a.status !== 'secured');
  const criticalCount = pending.filter((a) => a.riskTier === 'critical').length;
  const reusedCount = pending.filter((a) => a.reuseCount >= 2).length;
  const breachedCount = pending.filter((a) => a.breachCount > 0).length;

  if (summaries.length === 0) {
    return {
      id: randomId('msg'),
      role: 'alfred',
      timestamp: new Date().toISOString(),
      text: 'Good day. Whenever you are ready, import a password CSV or quick-pick your most important accounts and we will harden them one by one — entirely on your Pixel.',
      chips: ['How do Pixel Passkeys work?', 'Split-screen tips'],
    };
  }

  if (!activeAccount) {
    return {
      id: randomId('msg'),
      role: 'alfred',
      timestamp: new Date().toISOString(),
      text: `Every account in your list (${summaries.length}) is now secured and staged in your encrypted local vault. Head to Vault whenever you're ready to export to Bitwarden, 1Password, or Google Password Manager.`,
      chips: ['Open Vault', 'Check Privacy Ledger'],
    };
  }

  const findings: string[] = [];
  if (criticalCount > 0) {
    findings.push(`${criticalCount} critical`);
  }
  if (reusedCount > 0) {
    findings.push(`${reusedCount} sharing reused passwords`);
  }
  if (breachedCount > 0) {
    findings.push(`${breachedCount} found in breaches`);
  }

  const findingsText =
    findings.length > 0
      ? `I found ${findings.join(', ')} across ${summaries.length} accounts — all analyzed on-device.`
      : `I've organized ${summaries.length} accounts on-device by impact.`;

  const playbook = resolveSafePlaybook(activeAccount);
  const topReason = activeAccount.riskReasons[0]
    ? ` (${activeAccount.riskReasons[0].toLowerCase()})`
    : '';

  return {
    id: randomId('msg'),
    role: 'alfred',
    timestamp: new Date().toISOString(),
    accountId: activeAccount.id,
    text: `${findingsText} Let's start with ${activeAccount.serviceName}${topReason}. ${playbook.conciergeTip}`,
    chips: ['Why this account first?', 'How do Pixel Passkeys work?', 'Split-screen tips', 'Skip for now'],
  };
}

export function buildAccountFocusMessage(account: SafeAccountSummary): ChatMessage {
  const playbook = resolveSafePlaybook(account);
  const reasons =
    account.riskReasons.length > 0
      ? `Priority factors: ${account.riskReasons.join(' · ')}. `
      : '';

  return {
    id: randomId('msg'),
    role: 'alfred',
    timestamp: new Date().toISOString(),
    accountId: account.id,
    text: `Up next: ${account.serviceName} (${account.domain}). ${reasons}${playbook.conciergeTip}`,
    chips: ['Why this account first?', 'Passkey vs TOTP?', 'Skip for now'],
  };
}

export function buildAccountSecuredMessage(
  secured: SafeAccountSummary,
  mfaMethod: MfaMethod,
  nextAccount?: SafeAccountSummary,
  remainingCount = 0,
): ChatMessage {
  const mfaLabel =
    mfaMethod === 'passkey'
      ? 'with a Pixel Passkey'
      : mfaMethod === 'totp'
        ? 'with TOTP authenticator verification'
        : mfaMethod === 'security_key'
          ? 'with a security key'
          : mfaMethod === 'sms'
            ? 'with SMS 2FA noted'
            : 'with a fresh unique password';

  if (!nextAccount) {
    return {
      id: randomId('msg'),
      role: 'alfred',
      timestamp: new Date().toISOString(),
      text: `${secured.serviceName} is now encrypted and staged in your local vault ${mfaLabel}. That completes every account in your queue — splendid work. Open your Vault to export to your password manager.`,
      chips: ['Open Vault', 'Check Privacy Ledger'],
    };
  }

  return {
    id: randomId('msg'),
    role: 'alfred',
    timestamp: new Date().toISOString(),
    accountId: nextAccount.id,
    text: `${secured.serviceName} is staged in your encrypted local vault ${mfaLabel}. ${remainingCount} remaining — let's move on to ${nextAccount.serviceName}.`,
    chips: ['Why this account first?', 'Split-screen tips', 'Skip for now'],
  };
}

export function respondToUserMessage(
  rawInput: string,
  summaries: readonly SafeAccountSummary[],
  activeAccount?: SafeAccountSummary,
): ConciergeReply {
  const query = rawInput.trim().toLowerCase();
  const timestamp = new Date().toISOString();

  if (query.includes('vault') || query.includes('export')) {
    return {
      message: {
        id: randomId('msg'),
        role: 'alfred',
        timestamp,
        text: 'Opening your encrypted Staging Vault. Your upgraded passwords and TOTP secrets are protected locally with AES-256-GCM and ready for 1-tap export to Bitwarden, 1Password, or Google Password Manager.',
      },
      action: { type: 'open_vault' },
    };
  }

  if (query.includes('privacy') || query.includes('ledger') || query.includes('network')) {
    return {
      message: {
        id: randomId('msg'),
        role: 'alfred',
        timestamp,
        text: 'Opening the Local-Only Privacy Ledger. You can inspect every outbound network call made during this session.',
      },
      action: { type: 'open_privacy_sheet' },
    };
  }

  if (query.includes('breach') || query.includes('hibp') || query.includes('pwned')) {
    return {
      message: {
        id: randomId('msg'),
        role: 'alfred',
        timestamp,
        text: 'I can check your passwords against Have I Been Pwned using strict k-anonymity — only the first 5 characters of each SHA-1 hash leave your Pixel, with Add-Padding enabled. Opening Queue to trigger the Private Breach Check.',
      },
      action: { type: 'open_breach_check' },
    };
  }

  if (query === 'skip' || query.includes('skip for now') || query === 'next') {
    return {
      message: {
        id: randomId('msg'),
        role: 'alfred',
        timestamp,
        text: activeAccount
          ? `No rush — I've moved ${activeAccount.serviceName} down the queue for now.`
          : 'Moving to the next item in your queue.',
      },
      action: { type: 'skip_current' },
    };
  }

  if (query.includes('split') || query.includes('pixel')) {
    if (query.includes('passkey')) {
      return {
        message: {
          id: randomId('msg'),
          role: 'alfred',
          timestamp,
          text: 'Pixel Passkeys store a cryptographic private key inside your Pixel hardware security module (synced end-to-end via Google Password Manager). Unlike passwords or SMS codes, passkeys are immune to phishing because Chrome verifies the exact domain before signing in with your fingerprint.',
          chips: ['Passkey vs TOTP?', 'Split-screen tips'],
        },
      };
    }

    return {
      message: {
        id: randomId('msg'),
        role: 'alfred',
        timestamp,
        text: 'Android Split-Screen tip for Pixel: swipe up to Recents, tap the Alfred app icon -> "Split screen", then open Chrome in the lower pane. Tap Copy on the generated password in Alfred, paste directly into the service settings page, and tap Save to Staging Vault without losing your place.',
        chips: ['How do Pixel Passkeys work?', 'Why this account first?'],
      },
    };
  }

  if (query.includes('passkey') || query.includes('totp') || query.includes('2fa') || query.includes('sms')) {
    return {
      message: {
        id: randomId('msg'),
        role: 'alfred',
        timestamp,
        text: 'Order of strength: 1) Pixel Passkey (phishing-resistant, fingerprint login). 2) Authenticator App (TOTP 6-digit codes — offline and safe from SIM swaps). 3) SMS (only when a bank offers nothing stronger). On the card above, paste a service\'s TOTP setup key and Alfred verifies the live 6-digit code completely offline.',
        chips: ['Why this account first?', 'Split-screen tips'],
      },
    };
  }

  if (query.includes('why') || query.includes('rank') || query.includes('risk')) {
    if (activeAccount) {
      const playbook = resolveSafePlaybook(activeAccount);
      const reasons = activeAccount.riskReasons.join('; ') || 'high account impact';
      return {
        message: {
          id: randomId('msg'),
          role: 'alfred',
          timestamp,
          text: `${activeAccount.serviceName} is prioritized right now (Risk Score ${activeAccount.riskScore}/100) because: ${reasons}. ${playbook.passkeyNote}`,
          chips: ['How do Pixel Passkeys work?', 'Skip for now'],
        },
      };
    }
  }

  if (query.includes('status') || query.includes('progress') || query.includes('summary')) {
    const secured = summaries.filter((s) => s.status === 'secured').length;
    const remaining = summaries.length - secured;
    const criticalRemaining = summaries.filter(
      (s) => s.status !== 'secured' && s.riskTier === 'critical',
    ).length;
    return {
      message: {
        id: randomId('msg'),
        role: 'alfred',
        timestamp,
        text: `Progress report: ${secured} of ${summaries.length} accounts secured (${remaining} remaining, including ${criticalRemaining} critical). Zero plaintext credentials have left this device.`,
        chips: ['Open Vault', 'Check Privacy Ledger'],
      },
    };
  }

  // Check if user mentioned a specific service/domain from their queue
  const matched = summaries.find(
    (s) =>
      query.includes(s.serviceName.toLowerCase()) ||
      query.includes(s.domain.toLowerCase()) ||
      (s.playbookId && query.includes(s.playbookId.toLowerCase())),
  );
  if (matched) {
    return {
      message: buildAccountFocusMessage(matched),
      action: { type: 'focus_account', accountId: matched.id },
    };
  }

  return {
    message: {
      id: randomId('msg'),
      role: 'alfred',
      timestamp,
      text: activeAccount
        ? `I'm focused on ${activeAccount.serviceName} right now. Use the upgrade card above to generate a strong password, open its security page, configure ${activeAccount.recommendedMfa.toUpperCase()}, and save to your encrypted Staging Vault. You can also ask me "Why this account first?", "Split-screen tips", or type any service name to jump to it.`
        : 'Ask me about Pixel Passkeys, Split-Screen workflow, your progress, or type a service name to focus on it.',
      chips: ['Why this account first?', 'How do Pixel Passkeys work?', 'Progress'],
    },
  };
}

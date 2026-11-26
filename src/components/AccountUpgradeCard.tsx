import { useEffect, useMemo, useState } from 'react';
import {
  Check,
  Copy,
  ExternalLink,
  Fingerprint,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  SkipForward,
  Lock,
} from 'lucide-react';
import type { AccountRecord, MfaMethod } from '../types';
import {
  assessPasswordStrength,
  resolvePlaybookForAccount,
} from '../security/riskEngine';
import {
  generatePassphrase,
  generateRandomPassword,
} from '../security/passwordGenerator';
import { LiveTotpBadge } from './LiveTotpBadge';

export interface UpgradeDraft {
  accountId: string;
  username: string;
  newPassword: string;
  mfaMethod: MfaMethod;
  totpSecret?: string;
}

interface AccountUpgradeCardProps {
  account: AccountRecord;
  onSaveAndNext: (draft: UpgradeDraft) => void;
  onSkip: () => void;
  onNotify: (message: string) => void;
}

const MFA_LABELS: Record<MfaMethod, string> = {
  passkey: 'Pixel Passkey',
  totp: 'Authenticator (TOTP)',
  security_key: 'Security Key',
  sms: 'SMS / Push',
  none: 'Password Only',
};

export function AccountUpgradeCard({
  account,
  onSaveAndNext,
  onSkip,
  onNotify,
}: AccountUpgradeCardProps) {
  const playbook = useMemo(() => resolvePlaybookForAccount(account), [account]);

  const [genMode, setGenMode] = useState<'random' | 'passphrase'>('random');
  const [randomLength, setRandomLength] = useState<number>(20);
  const [includeSymbols, setIncludeSymbols] = useState<boolean>(true);
  const [wordCount, setWordCount] = useState<number>(5);

  const [username, setUsername] = useState<string>(account.username);
  const [generatedPassword, setGeneratedPassword] = useState<string>(() =>
    generateRandomPassword({ length: 20, includeSymbols: true }),
  );
  const [copiedPwd, setCopiedPwd] = useState(false);

  const [selectedMfa, setSelectedMfa] = useState<MfaMethod>(() =>
    account.totpSecret ? 'totp' : playbook.recommendedMfa,
  );
  const [totpInput, setTotpInput] = useState<string>(account.totpSecret ?? '');

  // Reset card state cleanly whenever the focused account changes
  useEffect(() => {
    setUsername(account.username);
    setGenMode('random');
    setRandomLength(20);
    setIncludeSymbols(true);
    setGeneratedPassword(generateRandomPassword({ length: 20, includeSymbols: true }));
    setSelectedMfa(account.totpSecret ? 'totp' : playbook.recommendedMfa);
    setTotpInput(account.totpSecret ?? '');
    setCopiedPwd(false);
  }, [account.id, account.username, account.totpSecret, playbook.recommendedMfa]);

  const strength = useMemo(
    () =>
      assessPasswordStrength(generatedPassword, [
        account.serviceName,
        account.domain,
        username,
      ]),
    [generatedPassword, account.serviceName, account.domain, username],
  );

  const regenerate = (
    nextMode: 'random' | 'passphrase' = genMode,
    nextLength: number = randomLength,
    nextSymbols: boolean = includeSymbols,
    nextWords: number = wordCount,
  ) => {
    const pwd =
      nextMode === 'random'
        ? generateRandomPassword({ length: nextLength, includeSymbols: nextSymbols })
        : generatePassphrase({ wordCount: nextWords });
    setGeneratedPassword(pwd);
    setCopiedPwd(false);
  };

  const handleModeSwitch = (mode: 'random' | 'passphrase') => {
    setGenMode(mode);
    regenerate(mode, randomLength, includeSymbols, wordCount);
  };

  const handleCopyPassword = async () => {
    try {
      await navigator.clipboard.writeText(generatedPassword);
    } catch {
      // Headless / permission fallback
    }
    setCopiedPwd(true);
    onNotify('New password copied to clipboard');
    window.setTimeout(() => setCopiedPwd(false), 1800);
  };

  const mfaChoices: MfaMethod[] = useMemo(() => {
    const base = new Set<MfaMethod>(playbook.mfaOptions);
    // Always let user pick TOTP or Password Only if desired
    base.add('totp');
    base.add('none');
    return Array.from(base);
  }, [playbook.mfaOptions]);

  const riskBadgeClass =
    account.riskTier === 'critical'
      ? 'badge-critical'
      : account.riskTier === 'high'
        ? 'badge-high'
        : account.riskTier === 'secured'
          ? 'badge-secured'
          : 'badge-medium';

  const handleSave = () => {
    onSaveAndNext({
      accountId: account.id,
      username: username.trim(),
      newPassword: generatedPassword,
      mfaMethod: selectedMfa,
      totpSecret: selectedMfa === 'totp' && totpInput.trim() ? totpInput.trim() : undefined,
    });
  };

  return (
    <article
      className="upgrade-card"
      aria-label={`Upgrade ${account.serviceName}`}
      data-testid="account-upgrade-card"
      data-account-id={account.id}
    >
      {/* Header */}
      <div className="upgrade-card-header">
        <div>
          <h3 className="upgrade-service-name" data-testid="upgrade-service-name">
            {account.serviceName}
          </h3>
          <div className="upgrade-domain">
            {account.domain}
            {account.androidPackage ? ` · ${account.androidPackage}` : ''}
          </div>
        </div>
        <span className={`badge ${riskBadgeClass}`}>
          {account.riskTier.toUpperCase()} · {account.riskScore}
        </span>
      </div>

      {/* Risk Reasons */}
      {account.riskReasons.length > 0 && (
        <div className="risk-reasons-row">
          {account.riskReasons.map((reason) => (
            <span key={reason} className="badge badge-low">
              {reason}
            </span>
          ))}
        </div>
      )}

      {/* Local-only Username Field */}
      <div>
        <label className="input-label" htmlFor={`username-${account.id}`}>
          Account Username / Email (stays local)
        </label>
        <input
          id={`username-${account.id}`}
          data-testid="upgrade-username-input"
          type="text"
          className="input-field"
          placeholder="you@example.com or handle"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
        />
      </div>

      {/* Step 1: CSPRNG Password Generator */}
      <div className="upgrade-section">
        <div className="step-label">
          <span>1 · Generate New Password</span>
          <div className="segmented-control" role="tablist" aria-label="Password generator mode">
            <button
              type="button"
              role="tab"
              aria-selected={genMode === 'random'}
              className={`segmented-btn ${genMode === 'random' ? 'active' : ''}`}
              onClick={() => handleModeSwitch('random')}
              data-testid="mode-random-btn"
            >
              Random
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={genMode === 'passphrase'}
              className={`segmented-btn ${genMode === 'passphrase' ? 'active' : ''}`}
              onClick={() => handleModeSwitch('passphrase')}
              data-testid="mode-passphrase-btn"
            >
              Passphrase
            </button>
          </div>
        </div>

        <div className="password-stage-box">
          <div className="password-readout" data-testid="generated-password-readout">
            {generatedPassword}
          </div>

          <div className="strength-meter">
            <div className="strength-bars" aria-hidden="true">
              {[0, 1, 2, 3].map((idx) => (
                <div
                  key={idx}
                  className={`strength-bar ${idx < Math.max(1, strength.score) ? `filled-${Math.max(1, strength.score)}` : ''}`}
                />
              ))}
            </div>
            <span className="strength-text" data-testid="generated-strength-text">
              {strength.score}/4 · {strength.crackTimeDisplay}
            </span>
          </div>

          {genMode === 'random' ? (
            <div className="length-row">
              <label htmlFor="pwd-length-range">
                Length: <strong className="mono">{randomLength}</strong>
              </label>
              <input
                id="pwd-length-range"
                type="range"
                min={14}
                max={32}
                value={randomLength}
                onChange={(e) => {
                  const val = Number(e.target.value);
                  setRandomLength(val);
                  regenerate('random', val, includeSymbols, wordCount);
                }}
              />
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => {
                  const next = !includeSymbols;
                  setIncludeSymbols(next);
                  regenerate('random', randomLength, next, wordCount);
                }}
              >
                {includeSymbols ? 'Symbols: On' : 'Symbols: Off'}
              </button>
            </div>
          ) : (
            <div className="length-row">
              <label htmlFor="word-count-range">
                Words: <strong className="mono">{wordCount}</strong>
              </label>
              <input
                id="word-count-range"
                type="range"
                min={4}
                max={7}
                value={wordCount}
                onChange={(e) => {
                  const val = Number(e.target.value);
                  setWordCount(val);
                  regenerate('passphrase', randomLength, includeSymbols, val);
                }}
              />
            </div>
          )}

          <div className="password-actions">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => regenerate()}
              data-testid="regenerate-password-btn"
            >
              <RefreshCw size={14} />
              Regenerate
            </button>
            <button
              type="button"
              className="btn btn-soft btn-sm"
              onClick={handleCopyPassword}
              data-testid="copy-password-btn"
            >
              {copiedPwd ? <Check size={14} /> : <Copy size={14} />}
              {copiedPwd ? 'Copied' : 'Copy Password'}
            </button>
          </div>
        </div>
      </div>

      {/* Step 2: Direct Security & 2FA Links from Playbook Registry */}
      <div className="upgrade-section">
        <div className="step-label">
          <span>2 · Open Service Security Settings</span>
        </div>
        <div className="direct-links-row">
          <a
            href={playbook.passwordChangeUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="btn btn-secondary btn-sm"
            data-testid="password-change-link"
          >
            Change Password
            <ExternalLink size={13} />
          </a>
          <a
            href={playbook.mfaSetupUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="btn btn-secondary btn-sm"
            data-testid="mfa-setup-link"
          >
            Passkeys &amp; 2FA
            <ExternalLink size={13} />
          </a>
        </div>
      </div>

      {/* Step 3: Service-Aware Pixel Passkey / 2FA Setup + Live TOTP Verifier */}
      <div className="upgrade-section">
        <div className="step-label">
          <span>3 · Enable Pixel Passkey or 2FA</span>
        </div>

        <div className="mfa-options-grid" role="radiogroup" aria-label="2FA method">
          {mfaChoices.map((method) => {
            const isSelected = selectedMfa === method;
            const isRecommended = playbook.recommendedMfa === method && method !== 'none';
            return (
              <button
                key={method}
                type="button"
                role="radio"
                aria-checked={isSelected}
                className={`mfa-pill ${isSelected ? 'active' : ''}`}
                onClick={() => setSelectedMfa(method)}
                data-testid={`mfa-option-${method}`}
              >
                {method === 'passkey' && <Fingerprint size={14} />}
                {method === 'totp' && <KeyRound size={14} />}
                {method === 'sms' && <Smartphone size={14} />}
                {method === 'security_key' && <ShieldCheck size={14} />}
                {MFA_LABELS[method]}
                {isRecommended && <span className="mfa-rec-tag">Best</span>}
              </button>
            );
          })}
        </div>

        <div className="card-subtle" style={{ fontSize: '0.8rem', color: 'var(--ink-secondary)' }}>
          {playbook.passkeyNote}
        </div>

        {selectedMfa === 'totp' && (
          <div className="totp-verifier-box" data-testid="totp-setup-panel">
            <div>
              <label className="input-label" htmlFor={`totp-secret-${account.id}`}>
                Paste TOTP Setup Key (Base32) or <code>otpauth://</code> URI
              </label>
              <input
                id={`totp-secret-${account.id}`}
                data-testid="totp-secret-input"
                type="text"
                className="input-field mono"
                placeholder="e.g. JBSWY3DPEHPK3PXP or otpauth://totp/…"
                value={totpInput}
                onChange={(e) => setTotpInput(e.target.value)}
                autoComplete="off"
                spellCheck={false}
              />
            </div>

            {totpInput.trim().length > 0 && (
              <LiveTotpBadge
                secretOrUri={totpInput}
                onCopy={() => onNotify('6-digit TOTP code copied')}
              />
            )}
          </div>
        )}
      </div>

      {/* Step 4: Save to Staging Vault & Next */}
      <div className="upgrade-footer-actions">
        <button
          type="button"
          className="btn btn-primary btn-full"
          onClick={handleSave}
          data-testid="save-vault-next-btn"
        >
          <Lock size={16} />
          Save to Staging Vault &amp; Next
        </button>
        <button
          type="button"
          className="btn btn-ghost btn-sm btn-full"
          onClick={onSkip}
          data-testid="skip-account-btn"
        >
          <SkipForward size={14} />
          Skip for now
        </button>
      </div>
    </article>
  );
}

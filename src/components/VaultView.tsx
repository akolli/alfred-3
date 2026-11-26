import { useState, type FormEvent } from 'react';
import {
  Lock,
  Unlock,
  Eye,
  EyeOff,
  Copy,
  Check,
  Download,
  Trash2,
  ShieldCheck,
  AlertTriangle,
} from 'lucide-react';
import type { StagedCredential, VaultEnvelope } from '../types';
import { assessPasswordStrength } from '../security/riskEngine';
import {
  exportBitwardenJson,
  exportGooglePasswordManagerCsv,
  exportOnePasswordCsv,
  triggerLocalDownload,
} from '../security/exporters';
import { LiveTotpBadge } from './LiveTotpBadge';

interface VaultViewProps {
  envelope: VaultEnvelope | null;
  isUnlocked: boolean;
  entries: StagedCredential[];
  busy: boolean;
  error: string | null;
  onCreateVault: (passphrase: string) => Promise<void>;
  onUnlockVault: (passphrase: string) => Promise<void>;
  onLockVault: () => void;
  onWipeVault: () => void;
  onNotify: (message: string) => void;
}

export function VaultView({
  envelope,
  isUnlocked,
  entries,
  busy,
  error,
  onCreateVault,
  onUnlockVault,
  onLockVault,
  onWipeVault,
  onNotify,
}: VaultViewProps) {
  const [passphrase, setPassphrase] = useState('');
  const [confirm, setConfirm] = useState('');
  const [localError, setLocalError] = useState<string | null>(null);
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [confirmWipe, setConfirmWipe] = useState(false);

  const strength = !envelope && passphrase ? assessPasswordStrength(passphrase) : null;

  const handleAuthSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setLocalError(null);

    if (!envelope) {
      if (passphrase.length < 8) {
        setLocalError('Choose a passphrase of at least 8 characters.');
        return;
      }
      if (passphrase !== confirm) {
        setLocalError('Passphrases do not match.');
        return;
      }
      await onCreateVault(passphrase);
    } else {
      if (!passphrase) {
        setLocalError('Enter your staging vault passphrase.');
        return;
      }
      await onUnlockVault(passphrase);
    }
    setPassphrase('');
    setConfirm('');
  };

  const toggleReveal = (id: string) => {
    setRevealedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleCopy = async (key: string, value: string, label: string) => {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      // Clipboard fallback
    }
    setCopiedKey(key);
    onNotify(`${label} copied`);
    window.setTimeout(() => setCopiedKey(null), 1600);
  };

  const handleExportBitwarden = () => {
    const content = exportBitwardenJson(entries);
    triggerLocalDownload(
      content,
      `alfred-vault-bitwarden-${new Date().toISOString().slice(0, 10)}.json`,
      'application/json;charset=utf-8',
    );
    onNotify('Exported Bitwarden JSON (with TOTP)');
  };

  const handleExportOnePassword = () => {
    const content = exportOnePasswordCsv(entries);
    triggerLocalDownload(
      content,
      `alfred-vault-1password-${new Date().toISOString().slice(0, 10)}.csv`,
      'text/csv;charset=utf-8',
    );
    onNotify('Exported 1Password CSV');
  };

  const handleExportGoogle = () => {
    const content = exportGooglePasswordManagerCsv(entries);
    triggerLocalDownload(
      content,
      `alfred-vault-google-passwords-${new Date().toISOString().slice(0, 10)}.csv`,
      'text/csv;charset=utf-8',
    );
    onNotify('Exported Google Password Manager CSV');
  };

  const handleConfirmWipe = () => {
    setConfirmWipe(false);
    setRevealedIds({});
    onWipeVault();
  };

  // Locked or Uninitialized State
  if (!isUnlocked) {
    return (
      <div className="view-container" data-testid="vault-locked-view">
        <div>
          <p className="eyebrow">AES-256-GCM · PBKDF2 310k</p>
          <h1 className="serif-title">Staging Vault</h1>
        </div>

        <form className="card" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }} onSubmit={handleAuthSubmit}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <Lock size={20} color="var(--emerald)" />
            <h2 className="serif-heading">
              {envelope ? 'Unlock Encrypted Vault' : 'Create Local Staging Vault'}
            </h2>
          </div>

          <p className="muted-copy" style={{ fontSize: '0.84rem' }}>
            {envelope
              ? `Your local staging vault holds ${envelope.entryCount} encrypted credential${envelope.entryCount === 1 ? '' : 's'}. Enter your passphrase to view or export.`
              : 'Upgraded passwords and TOTP secrets are encrypted strictly on your Pixel before being stored locally. Alfred cannot recover a forgotten passphrase.'}
          </p>

          <div>
            <label className="input-label" htmlFor="vault-passphrase-input">
              Vault Passphrase
            </label>
            <input
              id="vault-passphrase-input"
              data-testid="vault-passphrase-input"
              type="password"
              autoComplete={envelope ? 'current-password' : 'new-password'}
              className="input-field"
              placeholder={envelope ? 'Enter vault passphrase…' : 'Create a strong passphrase…'}
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              disabled={busy}
            />
          </div>

          {!envelope && strength && (
            <div className="strength-meter">
              <div className="strength-bars">
                {[0, 1, 2, 3].map((idx) => (
                  <div
                    key={idx}
                    className={`strength-bar ${idx < Math.max(1, strength.score) ? `filled-${Math.max(1, strength.score)}` : ''}`}
                  />
                ))}
              </div>
              <span className="strength-text">
                {strength.score}/4 · {strength.crackTimeDisplay}
              </span>
            </div>
          )}

          {!envelope && (
            <div>
              <label className="input-label" htmlFor="vault-confirm-input">
                Confirm Passphrase
              </label>
              <input
                id="vault-confirm-input"
                data-testid="vault-confirm-input"
                type="password"
                autoComplete="new-password"
                className="input-field"
                placeholder="Re-enter passphrase…"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                disabled={busy}
              />
            </div>
          )}

          {(localError || error) && (
            <div className="error-banner" role="alert" data-testid="vault-error-banner">
              {localError || error}
            </div>
          )}

          <button
            type="submit"
            className="btn btn-primary btn-full"
            disabled={busy}
            data-testid="vault-auth-submit-btn"
          >
            <Unlock size={16} />
            {busy
              ? 'Deriving AES-256 key (310k rounds)…'
              : envelope
                ? 'Unlock Staging Vault'
                : 'Initialize Encrypted Vault'}
          </button>
        </form>

        {envelope && (
          <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: 'var(--risk-critical)' }}>
              <AlertTriangle size={16} />
              <strong style={{ fontSize: '0.88rem' }}>Forgot passphrase?</strong>
            </div>
            <p className="muted-copy" style={{ fontSize: '0.82rem' }}>
              Because encryption is 100% local, a forgotten passphrase cannot be reset. You can wipe
              the local vault and start fresh.
            </p>
            {!confirmWipe ? (
              <button
                type="button"
                className="btn btn-danger btn-sm"
                onClick={() => setConfirmWipe(true)}
                data-testid="vault-wipe-init-btn"
              >
                <Trash2 size={14} />
                Wipe Staging Vault
              </button>
            ) : (
              <div style={{ display: 'flex', gap: '8px' }}>
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  onClick={handleConfirmWipe}
                  data-testid="vault-wipe-confirm-btn"
                >
                  Yes, Permanently Wipe
                </button>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => setConfirmWipe(false)}
                >
                  Cancel
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    );
  }

  // Unlocked Vault View
  return (
    <div className="view-container" data-testid="vault-unlocked-view">
      <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '10px' }}>
        <div>
          <p className="eyebrow">Unlocked · Local AES-256-GCM</p>
          <h1 className="serif-title">Staging Vault ({entries.length})</h1>
        </div>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={onLockVault}
          data-testid="vault-lock-btn"
        >
          <Lock size={14} />
          Lock
        </button>
      </div>

      {/* 1-Tap Exporters */}
      <section className="card" aria-labelledby="vault-export-heading">
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '6px' }}>
          <Download size={17} color="var(--emerald)" />
          <h2 id="vault-export-heading" className="serif-heading">
            1-Tap Export to Password Manager
          </h2>
        </div>
        <p className="muted-copy" style={{ fontSize: '0.82rem', marginBottom: '12px' }}>
          Generates a local file directly on your Pixel — zero cloud upload. Delete the exported
          file from Downloads after importing.
        </p>

        <div className="export-grid">
          <button
            type="button"
            className="btn btn-primary btn-sm btn-full"
            disabled={entries.length === 0}
            onClick={handleExportBitwarden}
            data-testid="export-bitwarden-btn"
          >
            <Download size={15} />
            Export Bitwarden JSON (includes TOTP)
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm btn-full"
            disabled={entries.length === 0}
            onClick={handleExportOnePassword}
            data-testid="export-1password-btn"
          >
            <Download size={15} />
            Export 1Password CSV (includes OTPAuth)
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm btn-full"
            disabled={entries.length === 0}
            onClick={handleExportGoogle}
            data-testid="export-google-btn"
          >
            <Download size={15} />
            Export Google Password Manager CSV
          </button>
        </div>
      </section>

      {/* Staged Entries */}
      {entries.length === 0 ? (
        <div className="card" style={{ textAlign: 'center', padding: '24px 16px' }}>
          <ShieldCheck size={24} color="var(--emerald)" style={{ marginBottom: '8px' }} />
          <p className="muted-copy">
            Your encrypted Staging Vault is ready. Upgrade an account in Alfred Chat and tap{' '}
            <strong>Save to Staging Vault &amp; Next</strong> to stage it here.
          </p>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }} data-testid="vault-entries-list">
          {entries.map((entry) => {
            const revealed = !!revealedIds[entry.id];
            return (
              <article key={entry.id} className="vault-entry" data-testid={`vault-entry-${entry.domain}`}>
                <div className="vault-entry-top">
                  <div>
                    <div style={{ fontWeight: 600, fontSize: '1rem' }}>{entry.serviceName}</div>
                    <div className="mono" style={{ fontSize: '0.75rem', color: 'var(--ink-tertiary)' }}>
                      {entry.domain}
                    </div>
                  </div>
                  <span className="badge badge-secured">
                    {entry.mfaMethod === 'passkey'
                      ? 'Pixel Passkey'
                      : entry.mfaMethod === 'totp'
                        ? 'TOTP 2FA'
                        : entry.mfaMethod === 'security_key'
                          ? 'Security Key'
                          : entry.mfaMethod === 'sms'
                            ? 'SMS 2FA'
                            : 'Upgraded'}
                  </span>
                </div>

                {/* Username Row */}
                {entry.username && (
                  <div className="vault-cred-row">
                    <div style={{ minWidth: 0 }}>
                      <div className="vault-cred-label">Username</div>
                      <div className="vault-cred-value">{entry.username}</div>
                    </div>
                    <div className="vault-cred-actions">
                      <button
                        type="button"
                        className="icon-btn"
                        aria-label={`Copy username for ${entry.serviceName}`}
                        onClick={() => handleCopy(`${entry.id}-user`, entry.username, 'Username')}
                      >
                        {copiedKey === `${entry.id}-user` ? <Check size={15} /> : <Copy size={15} />}
                      </button>
                    </div>
                  </div>
                )}

                {/* Masked Password Row */}
                <div className="vault-cred-row">
                  <div style={{ minWidth: 0 }}>
                    <div className="vault-cred-label">Password</div>
                    <div
                      className="vault-cred-value"
                      data-testid={`vault-password-${entry.domain}`}
                    >
                      {revealed ? entry.password : '••••••••••••••••••••'}
                    </div>
                  </div>
                  <div className="vault-cred-actions">
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={revealed ? 'Hide password' : 'Reveal password'}
                      onClick={() => toggleReveal(entry.id)}
                      data-testid={`vault-reveal-${entry.domain}`}
                    >
                      {revealed ? <EyeOff size={15} /> : <Eye size={15} />}
                    </button>
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={`Copy password for ${entry.serviceName}`}
                      onClick={() => handleCopy(`${entry.id}-pwd`, entry.password, 'Password')}
                    >
                      {copiedKey === `${entry.id}-pwd` ? <Check size={15} /> : <Copy size={15} />}
                    </button>
                  </div>
                </div>

                {/* Live Ticking TOTP Code */}
                {entry.totpSecret && (
                  <LiveTotpBadge
                    secretOrUri={entry.totpSecret}
                    compact
                    onCopy={() => onNotify(`TOTP code copied for ${entry.serviceName}`)}
                  />
                )}
              </article>
            );
          })}
        </div>
      )}

      {/* Wipe Staging Vault */}
      <section className="card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: 'var(--risk-critical)' }}>
          <Trash2 size={16} />
          <strong style={{ fontSize: '0.88rem' }}>Wipe Staging Vault</strong>
        </div>
        <p className="muted-copy" style={{ fontSize: '0.82rem' }}>
          Once you have exported and verified your credentials inside your main password manager,
          wipe Alfred&apos;s local staging vault cleanly.
        </p>

        {!confirmWipe ? (
          <button
            type="button"
            className="btn btn-danger btn-sm"
            onClick={() => setConfirmWipe(true)}
            data-testid="vault-wipe-init-btn"
          >
            <Trash2 size={14} />
            Wipe Staging Vault
          </button>
        ) : (
          <div style={{ display: 'flex', gap: '8px' }}>
            <button
              type="button"
              className="btn btn-danger btn-sm"
              onClick={handleConfirmWipe}
              data-testid="vault-wipe-confirm-btn"
            >
              Confirm Permanent Wipe
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setConfirmWipe(false)}
            >
              Cancel
            </button>
          </div>
        )}
      </section>
    </div>
  );
}

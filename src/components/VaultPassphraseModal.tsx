import { useState, type FormEvent } from 'react';
import { Lock, Shield, X } from 'lucide-react';
import { assessPasswordStrength } from '../security/riskEngine';

interface VaultPassphraseModalProps {
  open: boolean;
  mode: 'create' | 'unlock';
  busy: boolean;
  error: string | null;
  onClose: () => void;
  onSubmit: (passphrase: string) => Promise<void>;
}

export function VaultPassphraseModal({
  open,
  mode,
  busy,
  error,
  onClose,
  onSubmit,
}: VaultPassphraseModalProps) {
  const [passphrase, setPassphrase] = useState('');
  const [confirm, setConfirm] = useState('');
  const [localError, setLocalError] = useState<string | null>(null);

  if (!open) return null;

  const strength = mode === 'create' && passphrase ? assessPasswordStrength(passphrase) : null;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setLocalError(null);

    if (mode === 'create') {
      if (passphrase.length < 8) {
        setLocalError('Use at least 8 characters for your local vault passphrase.');
        return;
      }
      if (passphrase !== confirm) {
        setLocalError('Passphrases do not match.');
        return;
      }
    } else if (!passphrase) {
      setLocalError('Enter your staging vault passphrase to unlock.');
      return;
    }

    await onSubmit(passphrase);
    setPassphrase('');
    setConfirm('');
  };

  return (
    <div
      className="sheet-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="vault-modal-title"
      data-testid="vault-passphrase-modal"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
    >
      <div className="sheet-panel">
        <div className="sheet-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Lock size={19} color="var(--emerald)" />
            <h2 id="vault-modal-title" className="serif-heading">
              {mode === 'create' ? 'Set Staging Vault Passphrase' : 'Unlock Staging Vault'}
            </h2>
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={onClose}
            disabled={busy}
            aria-label="Close"
          >
            <X size={18} />
          </button>
        </div>

        <form className="sheet-body" onSubmit={handleSubmit}>
          <p className="muted-copy" style={{ fontSize: '0.84rem' }}>
            {mode === 'create'
              ? 'Alfred encrypts your upgraded credentials locally with AES-256-GCM + PBKDF2-SHA256 (310,000 rounds). This passphrase never leaves your Pixel.'
              : 'Enter your passphrase to unlock the encrypted local Staging Vault and save this credential.'}
          </p>

          <div>
            <label className="input-label" htmlFor="modal-vault-passphrase">
              Vault Passphrase
            </label>
            <input
              id="modal-vault-passphrase"
              data-testid="modal-vault-passphrase"
              type="password"
              autoComplete={mode === 'create' ? 'new-password' : 'current-password'}
              className="input-field"
              placeholder={mode === 'create' ? 'Choose a strong local passphrase…' : 'Enter vault passphrase…'}
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              disabled={busy}
              autoFocus
            />
          </div>

          {mode === 'create' && strength && (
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

          {mode === 'create' && (
            <div>
              <label className="input-label" htmlFor="modal-vault-confirm">
                Confirm Passphrase
              </label>
              <input
                id="modal-vault-confirm"
                data-testid="modal-vault-confirm"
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
            <div className="error-banner" role="alert">
              {localError || error}
            </div>
          )}

          <button
            type="submit"
            className="btn btn-primary btn-full"
            disabled={busy}
            data-testid="modal-vault-submit"
          >
            <Shield size={16} />
            {busy
              ? 'Deriving AES-256 key (310k rounds)…'
              : mode === 'create'
                ? 'Encrypt & Save Credential'
                : 'Unlock & Save Credential'}
          </button>
        </form>
      </div>
    </div>
  );
}

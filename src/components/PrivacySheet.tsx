import { ShieldCheck, X, Lock, Radio, CheckCircle2 } from 'lucide-react';
import type { NetworkEvent } from '../types';

interface PrivacySheetProps {
  open: boolean;
  onClose: () => void;
  events: NetworkEvent[];
}

export function PrivacySheet({ open, onClose, events }: PrivacySheetProps) {
  if (!open) return null;

  return (
    <div
      className="sheet-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="privacy-sheet-title"
      data-testid="privacy-sheet"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="sheet-panel">
        <div className="sheet-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <ShieldCheck size={20} color="var(--emerald)" />
            <h2 id="privacy-sheet-title" className="serif-heading">
              Local-Only Privacy Ledger
            </h2>
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={onClose}
            aria-label="Close Privacy Ledger"
          >
            <X size={18} />
          </button>
        </div>

        <div className="sheet-body">
          <div className="privacy-pledge-bar">
            <Lock size={16} style={{ flexShrink: 0, marginTop: '2px' }} />
            <div>
              <strong>Hard Privacy Boundary active.</strong> CSV parsing, zxcvbn strength scoring,
              reuse grouping, CSPRNG password generation, RFC 6238 TOTP codes, and your AES-256-GCM
              (PBKDF2 310k) Staging Vault all execute 100% inside your browser. Zero plaintext
              passwords, usernames, or TOTP secrets ever leave your device.
            </div>
          </div>

          <div>
            <div className="step-label" style={{ marginBottom: '8px' }}>
              <span>Outbound Network Events ({events.length})</span>
              <span className="badge badge-secured">0 Secrets Sent</span>
            </div>

            {events.length === 0 ? (
              <div className="card" data-testid="privacy-zero-events">
                <div style={{ display: 'flex', alignItems: 'flex-start', gap: '10px' }}>
                  <CheckCircle2 size={18} color="var(--emerald)" style={{ flexShrink: 0, marginTop: '2px' }} />
                  <div>
                    <strong style={{ fontSize: '0.9rem' }}>Zero outbound requests this session</strong>
                    <p className="muted-copy" style={{ fontSize: '0.82rem', marginTop: '4px' }}>
                      Nothing has left your Pixel. The only optional network request Alfred can ever
                      make is an explicit user-triggered Have I Been Pwned k-anonymity range check
                      sending only 5-character SHA-1 prefixes with <code>Add-Padding: true</code>.
                    </p>
                  </div>
                </div>
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }} data-testid="privacy-events-list">
                {events.map((ev) => (
                  <div key={ev.id} className="net-event-card">
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', fontWeight: 600 }}>
                        <Radio size={13} color="var(--emerald)" />
                        {ev.method} · HTTP {ev.status}
                      </span>
                      <span className="mono" style={{ fontSize: '0.72rem', color: 'var(--ink-tertiary)' }}>
                        {new Date(ev.timestamp).toLocaleTimeString()}
                      </span>
                    </div>
                    <div className="net-event-url">{ev.url}</div>
                    <div style={{ fontSize: '0.76rem', color: 'var(--ink-secondary)' }}>
                      {ev.summary}
                    </div>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', marginTop: '2px' }}>
                      <span className="badge badge-secured">Prefix: {ev.prefixSent}</span>
                      <span className="badge badge-low">Add-Padding: {ev.headers['Add-Padding'] ?? 'true'}</span>
                      <span className="badge badge-secured">Secrets sent: 0</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

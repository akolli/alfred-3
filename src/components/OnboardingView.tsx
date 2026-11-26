import { useRef, useState, type ChangeEvent } from 'react';
import {
  Upload,
  ChevronDown,
  ChevronUp,
  Check,
  Sparkles,
  ShieldCheck,
  ArrowRight,
  Lock,
} from 'lucide-react';
import { getQuickPickPlaybooks } from '../data/playbooks';

interface OnboardingViewProps {
  onImportCsvText: (csvText: string) => void;
  onQuickPickStart: (playbookIds: string[]) => void;
  onStartDemo: () => void;
  importError: string | null;
}

export function OnboardingView({
  onImportCsvText,
  onQuickPickStart,
  onStartDemo,
  importError,
}: OnboardingViewProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [showGuide, setShowGuide] = useState(false);
  const [selectedIds, setSelectedIds] = useState<string[]>([
    'google',
    'chase',
    'fidelity',
    'amazon',
  ]);

  const quickPickPlaybooks = getQuickPickPlaybooks();

  const togglePick = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    onImportCsvText(text);
    e.target.value = '';
  };

  return (
    <div className="view-container" data-testid="onboarding-view">
      <header className="onboarding-hero">
        <p className="eyebrow">Personal Security Concierge</p>
        <h1>Harden your accounts, one calm step at a time.</h1>
        <p className="muted-copy">
          Audit reused or weak passwords, upgrade to high-entropy credentials + Pixel Passkeys, and
          stage everything in an encrypted local vault ready to export.
        </p>
      </header>

      <div className="privacy-pledge-bar">
        <ShieldCheck size={17} style={{ flexShrink: 0, marginTop: '2px' }} />
        <div>
          <strong>100% On-Device.</strong> Your CSV, passwords, usernames, and TOTP keys never leave
          your Pixel. Designed for Chrome Android &amp; Split-Screen.
        </div>
      </div>

      {importError && (
        <div className="error-banner" role="alert">
          {importError}
        </div>
      )}

      {/* Card 1: Local CSV Import */}
      <section className="card" aria-labelledby="csv-import-heading">
        <div className="entry-card-header">
          <div>
            <p className="eyebrow">Option 1 · Full Audit</p>
            <h2 id="csv-import-heading" className="serif-heading">
              Import Password CSV Locally
            </h2>
          </div>
          <Lock size={18} color="var(--emerald)" />
        </div>
        <p className="muted-copy" style={{ fontSize: '0.84rem', marginBottom: '12px' }}>
          Supports Google Password Manager (including <code>android://</code> Pixel app entries),
          Chrome, Safari, Firefox, and Bitwarden CSV.
        </p>

        <input
          ref={fileInputRef}
          type="file"
          accept=".csv,text/csv,text/plain"
          className="sr-only"
          id="onboarding-csv-input"
          data-testid="onboarding-csv-input"
          onChange={handleFileChange}
        />

        <button
          type="button"
          className="btn btn-primary btn-full"
          onClick={() => fileInputRef.current?.click()}
          data-testid="onboarding-csv-btn"
        >
          <Upload size={16} />
          Choose Password CSV File
        </button>

        <button
          type="button"
          className="guide-toggle"
          onClick={() => setShowGuide((s) => !s)}
          aria-expanded={showGuide}
        >
          {showGuide ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
          20-second Pixel Chrome Export Guide
        </button>

        {showGuide && (
          <ol className="export-steps">
            <li>
              Open <strong>Chrome on Pixel</strong> and tap <strong>⋮ → Settings → Google Password Manager</strong>.
            </li>
            <li>
              Tap the <strong>Settings gear</strong> (bottom right) → <strong>Export passwords</strong> and verify with your fingerprint.
            </li>
            <li>
              Save the CSV to <strong>Downloads</strong>, then tap <em>Choose Password CSV File</em> above.
            </li>
            <li>
              Once imported into Alfred, <strong>delete the CSV from Files → Downloads</strong>.
            </li>
          </ol>
        )}
      </section>

      {/* Card 2: Quick-Pick Critical Accounts */}
      <section className="card" aria-labelledby="quick-pick-heading">
        <div className="entry-card-header">
          <div>
            <p className="eyebrow">Option 2 · No CSV Needed</p>
            <h2 id="quick-pick-heading" className="serif-heading">
              Quick-Pick Critical Accounts
            </h2>
          </div>
        </div>
        <p className="muted-copy" style={{ fontSize: '0.84rem' }}>
          Start directly with your highest-impact email, banking, brokerage, and shopping accounts.
        </p>

        <div className="quick-pick-grid">
          {quickPickPlaybooks.map((pb) => {
            const isSelected = selectedIds.includes(pb.id);
            return (
              <button
                key={pb.id}
                type="button"
                className={`quick-pick-tile ${isSelected ? 'selected' : ''}`}
                onClick={() => togglePick(pb.id)}
                aria-pressed={isSelected}
              >
                <span>
                  {pb.name}
                  <span className="quick-pick-cat">{pb.category}</span>
                </span>
                {isSelected && <Check size={15} style={{ flexShrink: 0 }} />}
              </button>
            );
          })}
        </div>

        <button
          type="button"
          className="btn btn-secondary btn-full"
          disabled={selectedIds.length === 0}
          onClick={() => onQuickPickStart(selectedIds)}
          data-testid="quick-pick-start-btn"
        >
          Start with {selectedIds.length} Selected Account{selectedIds.length === 1 ? '' : 's'}
          <ArrowRight size={15} />
        </button>
      </section>

      {/* Card 3: 1-Tap Demo Mode */}
      <section className="card" aria-labelledby="demo-mode-heading">
        <div className="entry-card-header">
          <div>
            <p className="eyebrow">Option 3 · Instant Preview</p>
            <h2 id="demo-mode-heading" className="serif-heading">
              Try 1-Tap Demo Mode
            </h2>
          </div>
          <Sparkles size={18} color="var(--emerald)" />
        </div>
        <p className="muted-copy" style={{ fontSize: '0.84rem', marginBottom: '12px' }}>
          Loads 10 synthetic weak &amp; reused accounts (including Pixel <code>android://</code>{' '}
          entries) so you can test Alfred Chat, live TOTP verification, and the encrypted Staging
          Vault immediately.
        </p>
        <button
          type="button"
          className="btn btn-soft btn-full"
          onClick={onStartDemo}
          data-testid="demo-mode-btn"
        >
          <Sparkles size={16} />
          Launch 10-Account Synthetic Demo
        </button>
      </section>
    </div>
  );
}

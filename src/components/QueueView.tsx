import { useMemo, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  ShieldAlert,
  Upload,
  Plus,
  CheckCircle2,
  ChevronRight,
  Radio,
} from 'lucide-react';
import type { AccountRecord } from '../types';
import type { HibpCheckProgress } from '../security/hibp';

type QueueFilter = 'all' | 'needs_action' | 'critical' | 'reused' | 'breached' | 'secured';

interface QueueViewProps {
  accounts: AccountRecord[];
  hibpChecking: boolean;
  hibpProgress: HibpCheckProgress | null;
  hibpError: string | null;
  onRunHibpCheck: () => Promise<void>;
  onImportCsvText: (csvText: string) => void;
  onQuickAddDomain: (domainOrService: string) => void;
  onSelectAccount: (accountId: string) => void;
}

export function QueueView({
  accounts,
  hibpChecking,
  hibpProgress,
  hibpError,
  onRunHibpCheck,
  onImportCsvText,
  onQuickAddDomain,
  onSelectAccount,
}: QueueViewProps) {
  const [filter, setFilter] = useState<QueueFilter>('all');
  const [domainInput, setDomainInput] = useState('');
  const [showHibpConfirm, setShowHibpConfirm] = useState(false);
  const csvInputRef = useRef<HTMLInputElement | null>(null);

  const stats = useMemo(() => {
    const total = accounts.length;
    const secured = accounts.filter((a) => a.status === 'secured').length;
    const critical = accounts.filter((a) => a.status !== 'secured' && a.riskTier === 'critical').length;
    const reused = accounts.filter((a) => a.status !== 'secured' && a.reuseCount >= 2).length;
    const breached = accounts.filter((a) => a.breachCount > 0).length;
    const checkableCount = accounts.filter((a) => a.hasPassword).length;
    return { total, secured, critical, reused, breached, checkableCount };
  }, [accounts]);

  const filteredAccounts = useMemo(() => {
    return accounts.filter((acc) => {
      switch (filter) {
        case 'needs_action':
          return acc.status !== 'secured';
        case 'critical':
          return acc.status !== 'secured' && acc.riskTier === 'critical';
        case 'reused':
          return acc.status !== 'secured' && acc.reuseCount >= 2;
        case 'breached':
          return acc.breachCount > 0;
        case 'secured':
          return acc.status === 'secured';
        default:
          return true;
      }
    });
  }, [accounts, filter]);

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    onImportCsvText(text);
    e.target.value = '';
  };

  const handleQuickAdd = (e: FormEvent) => {
    e.preventDefault();
    const cleaned = domainInput.trim();
    if (!cleaned) return;
    onQuickAddDomain(cleaned);
    setDomainInput('');
  };

  const handleTriggerHibp = async () => {
    setShowHibpConfirm(false);
    await onRunHibpCheck();
  };

  return (
    <div className="view-container" data-testid="queue-view">
      <div>
        <p className="eyebrow">Risk-Ranked Triage</p>
        <h1 className="serif-title">Security Queue</h1>
      </div>

      {/* Stats Strip */}
      <div className="stats-strip">
        <div className="stat-cell">
          <div className="stat-value">{stats.total}</div>
          <div className="stat-label">Total</div>
        </div>
        <div className="stat-cell">
          <div className="stat-value critical">{stats.critical}</div>
          <div className="stat-label">Critical</div>
        </div>
        <div className="stat-cell">
          <div className="stat-value">{stats.reused}</div>
          <div className="stat-label">Reused</div>
        </div>
        <div className="stat-cell">
          <div className="stat-value secured">{stats.secured}</div>
          <div className="stat-label">Secured</div>
        </div>
      </div>

      {/* Actions: Private Breach Check + Import CSV */}
      <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <div className="queue-tools-row">
          <button
            type="button"
            className="btn btn-soft btn-sm"
            disabled={hibpChecking || stats.checkableCount === 0}
            onClick={() => setShowHibpConfirm((prev) => !prev)}
            data-testid="hibp-trigger-btn"
          >
            <Radio size={15} />
            {hibpChecking && hibpProgress
              ? `Checking ${hibpProgress.completedPrefixes}/${hibpProgress.totalPrefixes} prefixes…`
              : 'Private Breach Check'}
          </button>

          <input
            ref={csvInputRef}
            type="file"
            accept=".csv,text/csv,text/plain"
            className="sr-only"
            data-testid="queue-csv-input"
            onChange={handleFileChange}
          />
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => csvInputRef.current?.click()}
            data-testid="queue-csv-btn"
          >
            <Upload size={14} />
            Import CSV
          </button>
        </div>

        {showHibpConfirm && (
          <div className="info-banner" data-testid="hibp-confirm-panel">
            <div style={{ marginBottom: '8px' }}>
              <strong>Strict k-Anonymity Check:</strong> Alfred computes SHA-1 locally and sends{' '}
              <strong>only the first 5 characters</strong> of each hash to{' '}
              <code className="mono">api.pwnedpasswords.com/range/</code> with{' '}
              <code className="mono">Add-Padding: true</code>. Plaintext passwords never leave your
              Pixel, and every call appears in the Privacy Ledger.
            </div>
            <div style={{ display: 'flex', gap: '8px' }}>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={handleTriggerHibp}
                data-testid="hibp-confirm-run-btn"
              >
                Run Private Breach Check
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setShowHibpConfirm(false)}
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {hibpError && (
          <div className="error-banner" role="alert">
            {hibpError}
          </div>
        )}

        {/* Quick Domain Add */}
        <form className="quick-add-form" onSubmit={handleQuickAdd}>
          <label htmlFor="quick-domain-input" className="sr-only">
            Quick add domain or service
          </label>
          <input
            id="quick-domain-input"
            data-testid="quick-domain-input"
            type="text"
            className="input-field"
            placeholder="Quick add service or domain (e.g. vanguard.com)…"
            value={domainInput}
            onChange={(e) => setDomainInput(e.target.value)}
          />
          <button
            type="submit"
            className="btn btn-secondary"
            disabled={!domainInput.trim()}
            data-testid="quick-domain-add-btn"
          >
            <Plus size={16} />
            Add
          </button>
        </form>
      </div>

      {/* Filters */}
      <div className="filter-scroll" role="tablist" aria-label="Filter queue">
        {(
          [
            ['all', `All (${accounts.length})`],
            ['needs_action', `Needs Action (${accounts.length - stats.secured})`],
            ['critical', `Critical (${stats.critical})`],
            ['reused', `Reused (${stats.reused})`],
            ['breached', `Breached (${stats.breached})`],
            ['secured', `Secured (${stats.secured})`],
          ] as [QueueFilter, string][]
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={filter === key}
            className={`filter-pill ${filter === key ? 'active' : ''}`}
            onClick={() => setFilter(key)}
            data-testid={`queue-filter-${key}`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Ranked List */}
      {filteredAccounts.length === 0 ? (
        <div className="card" style={{ textAlign: 'center', padding: '24px 16px' }}>
          <p className="muted-copy">No accounts match this filter yet.</p>
        </div>
      ) : (
        <div className="queue-list" data-testid="queue-list">
          {filteredAccounts.map((acc) => {
            const tierBadge =
              acc.riskTier === 'critical'
                ? 'badge-critical'
                : acc.riskTier === 'high'
                  ? 'badge-high'
                  : acc.riskTier === 'secured'
                    ? 'badge-secured'
                    : 'badge-medium';

            return (
              <button
                key={acc.id}
                type="button"
                className="queue-item"
                onClick={() => onSelectAccount(acc.id)}
                data-testid={`queue-item-${acc.domain}`}
              >
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="queue-item-title">
                    {acc.status === 'secured' ? (
                      <CheckCircle2 size={15} color="var(--emerald)" />
                    ) : acc.breachCount > 0 ? (
                      <ShieldAlert size={15} color="var(--risk-critical)" />
                    ) : null}
                    <span>{acc.serviceName}</span>
                    <span className={`badge ${tierBadge}`}>{acc.riskTier}</span>
                  </div>
                  <div className="queue-item-domain">
                    {acc.domain}
                    {acc.androidPackage ? ` · android` : ''} · {acc.category}
                  </div>
                  <div className="queue-item-reasons">
                    {acc.riskReasons.join(' · ')}
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '4px', flexShrink: 0 }}>
                  {acc.status !== 'secured' && (
                    <span className={`risk-score-pill ${tierBadge}`}>{acc.riskScore}</span>
                  )}
                  <ChevronRight size={16} color="var(--ink-tertiary)" />
                </div>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

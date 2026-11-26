import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  MessageSquare,
  ListChecks,
  Lock,
  ShieldCheck,
} from 'lucide-react';
import type {
  AccountRecord,
  AppView,
  ChatMessage,
  NetworkEvent,
  StagedCredential,
  VaultEnvelope,
} from './types';
import { createDemoAccounts } from './data/demoAccounts';
import {
  findPlaybookByDomain,
  getPlaybookById,
} from './data/playbooks';
import {
  normalizeServiceLocation,
  parsePasswordCsv,
} from './security/csvParser';
import {
  buildAccountFromPlaybook,
  buildAccountRecord,
  rankAccounts,
} from './security/riskEngine';
import {
  sanitizeAllForConcierge,
  sanitizeForConcierge,
} from './security/privacyFirewall';
import {
  checkAccountsAgainstHibp,
  type HibpCheckProgress,
} from './security/hibp';
import { subscribeNetworkEvents } from './security/networkLog';
import {
  decryptVault,
  encryptVault,
  encryptVaultWithKey,
  loadVaultEnvelopeFromStorage,
  saveVaultEnvelopeToStorage,
  wipeVaultFromStorage,
} from './security/vault';
import { randomId } from './security/cryptoUtils';
import {
  buildAccountFocusMessage,
  buildAccountSecuredMessage,
  buildTriageIntroMessage,
  respondToUserMessage,
} from './concierge/engine';
import { OnboardingView } from './components/OnboardingView';
import { ChatView } from './components/ChatView';
import { QueueView } from './components/QueueView';
import { VaultView } from './components/VaultView';
import { PrivacySheet } from './components/PrivacySheet';
import { VaultPassphraseModal } from './components/VaultPassphraseModal';
import type { UpgradeDraft } from './components/AccountUpgradeCard';

export function App() {
  const [view, setView] = useState<AppView>('onboarding');
  const [accounts, setAccounts] = useState<AccountRecord[]>([]);
  const [activeAccountId, setActiveAccountId] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [importError, setImportError] = useState<string | null>(null);

  // Privacy Ledger state
  const [privacyOpen, setPrivacyOpen] = useState(false);
  const [networkEvents, setNetworkEvents] = useState<NetworkEvent[]>([]);

  // HIBP breach check state
  const [hibpChecking, setHibpChecking] = useState(false);
  const [hibpProgress, setHibpProgress] = useState<HibpCheckProgress | null>(null);
  const [hibpError, setHibpError] = useState<string | null>(null);

  // Encrypted local staging vault state (keys & decrypted entries strictly in memory)
  const [vaultEnvelope, setVaultEnvelope] = useState<VaultEnvelope | null>(() =>
    loadVaultEnvelopeFromStorage(),
  );
  const [vaultKey, setVaultKey] = useState<CryptoKey | null>(null);
  const [vaultSalt, setVaultSalt] = useState<Uint8Array | null>(null);
  const [vaultEntries, setVaultEntries] = useState<StagedCredential[]>([]);
  const [vaultBusy, setVaultBusy] = useState(false);
  const [vaultError, setVaultError] = useState<string | null>(null);

  // Pending upgrade draft waiting for vault creation/unlock
  const [pendingDraft, setPendingDraft] = useState<UpgradeDraft | null>(null);

  // Toast notifications
  const [toast, setToast] = useState<string | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  const notify = useCallback((text: string) => {
    setToast(text);
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
    }, 2600);
  }, []);

  useEffect(() => {
    return subscribeNetworkEvents(setNetworkEvents);
  }, []);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  const isVaultUnlocked = vaultKey !== null && vaultSalt !== null;

  const activeAccount = useMemo(() => {
    if (activeAccountId) {
      const found = accounts.find((a) => a.id === activeAccountId && a.status !== 'secured');
      if (found) return found;
    }
    return accounts.find((a) => a.status !== 'secured');
  }, [accounts, activeAccountId]);

  const securedCount = useMemo(
    () => accounts.filter((a) => a.status === 'secured').length,
    [accounts],
  );

  const startSessionWithAccounts = useCallback((ranked: AccountRecord[], announce?: string) => {
    setAccounts(ranked);
    const first = ranked.find((a) => a.status !== 'secured');
    setActiveAccountId(first?.id ?? null);

    // Strictly pass ONLY sanitized non-secret summaries to concierge
    const safeSummaries = sanitizeAllForConcierge(ranked);
    const safeFirst = first ? sanitizeForConcierge(first) : undefined;
    const intro = buildTriageIntroMessage(safeSummaries, safeFirst);
    setMessages([intro]);
    setImportError(null);
    setView('chat');
    if (announce) notify(announce);
  }, [notify]);

  const handleImportCsvText = useCallback(
    (csvText: string, mergeExisting = false) => {
      try {
        const result = parsePasswordCsv(csvText);
        if (result.accounts.length === 0) {
          setImportError('No login rows found in that CSV file.');
          return;
        }
        const newRecords = result.accounts.map((row) =>
          buildAccountRecord({ ...row, source: 'csv' }),
        );
        const combined = mergeExisting ? [...accounts, ...newRecords] : newRecords;
        const ranked = rankAccounts(combined);
        const formatLabel =
          result.format === 'google'
            ? 'Google Password Manager'
            : result.format.charAt(0).toUpperCase() + result.format.slice(1);

        if (mergeExisting) {
          setAccounts(ranked);
          if (!activeAccountId) {
            setActiveAccountId(ranked.find((a) => a.status !== 'secured')?.id ?? null);
          }
          notify(`Imported ${newRecords.length} accounts (${formatLabel}) on-device`);
        } else {
          startSessionWithAccounts(
            ranked,
            `Imported ${newRecords.length} accounts (${formatLabel}) locally`,
          );
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Failed to parse CSV file.';
        setImportError(msg);
        notify(msg);
      }
    },
    [accounts, activeAccountId, notify, startSessionWithAccounts],
  );

  const handleQuickPickStart = useCallback(
    (playbookIds: string[]) => {
      const picked = playbookIds
        .map((id) => getPlaybookById(id))
        .filter((pb): pb is NonNullable<typeof pb> => Boolean(pb))
        .map((pb) => buildAccountFromPlaybook(pb, 'quick-pick'));

      if (picked.length === 0) return;
      const ranked = rankAccounts(picked);
      startSessionWithAccounts(ranked, `Queued ${ranked.length} critical accounts`);
    },
    [startSessionWithAccounts],
  );

  const handleStartDemo = useCallback(() => {
    const demo = createDemoAccounts();
    startSessionWithAccounts(demo, 'Loaded 10 synthetic demo accounts on-device');
  }, [startSessionWithAccounts]);

  const handleQuickAddDomain = useCallback(
    (rawInput: string) => {
      const cleaned = rawInput.trim();
      if (!cleaned) return;
      const existingPlaybook = findPlaybookByDomain(cleaned);
      let record: AccountRecord;
      if (existingPlaybook) {
        record = buildAccountFromPlaybook(existingPlaybook, 'manual');
      } else {
        const loc = normalizeServiceLocation(cleaned, '');
        record = buildAccountRecord({
          serviceName: loc.serviceName,
          domain: loc.domain,
          rawUrl: loc.normalizedUrl || `https://${loc.domain}`,
          username: '',
          password: '',
          source: 'manual',
        });
      }
      const ranked = rankAccounts([...accounts, record]);
      setAccounts(ranked);
      if (!activeAccountId) {
        setActiveAccountId(record.id);
      }
      notify(`Added ${record.serviceName} to Queue`);
    },
    [accounts, activeAccountId, notify],
  );

  const handleSelectAccountFromQueue = useCallback(
    (accountId: string) => {
      const target = accounts.find((a) => a.id === accountId);
      if (!target) return;
      if (target.status === 'secured') {
        notify(`${target.serviceName} is already secured in your Staging Vault`);
        setView('vault');
        return;
      }
      setActiveAccountId(target.id);
      const safe = sanitizeForConcierge(target);
      setMessages((prev) => [...prev, buildAccountFocusMessage(safe)]);
      setView('chat');
    },
    [accounts, notify],
  );

  const handleRunHibpCheck = useCallback(async () => {
    setHibpChecking(true);
    setHibpError(null);
    setHibpProgress({ completedPrefixes: 0, totalPrefixes: 0 });
    try {
      const result = await checkAccountsAgainstHibp(accounts, {
        onProgress: setHibpProgress,
      });

      const updated = rankAccounts(
        accounts.map((acc) => {
          if (acc.id in result.breachCountsByAccountId) {
            return {
              ...acc,
              breachChecked: true,
              breachCount: result.breachCountsByAccountId[acc.id],
            };
          }
          return acc;
        }),
      );

      setAccounts(updated);
      notify(
        result.breachedAccountsCount > 0
          ? `Found ${result.breachedAccountsCount} breached password${result.breachedAccountsCount === 1 ? '' : 's'} (${result.prefixesQueried} k-anon prefixes)`
          : `Checked ${result.prefixesQueried} prefixes — 0 breaches found`,
      );
    } catch (err) {
      setHibpError(
        err instanceof Error ? err.message : 'Unable to reach Have I Been Pwned range API.',
      );
    } finally {
      setHibpChecking(false);
    }
  }, [accounts, notify]);

  // ── Staging Vault Operations ────────────────────────────────────────────────

  const commitDraftToVault = useCallback(
    async (
      draft: UpgradeDraft,
      key: CryptoKey,
      salt: Uint8Array,
      currentEntries: StagedCredential[],
    ) => {
      const target = accounts.find((a) => a.id === draft.accountId);
      if (!target) return;

      const entry: StagedCredential = {
        id: randomId('cred'),
        accountId: target.id,
        serviceName: target.serviceName,
        domain: target.domain,
        url: target.rawUrl.startsWith('http') ? target.rawUrl : `https://${target.domain}`,
        username: draft.username,
        password: draft.newPassword,
        totpSecret: draft.totpSecret,
        mfaMethod: draft.mfaMethod,
        notes: target.notes,
        stagedAt: new Date().toISOString(),
      };

      const nextEntries = [
        entry,
        ...currentEntries.filter((e) => e.accountId !== target.id),
      ];

      const envelope = await encryptVaultWithKey(nextEntries, key, salt);
      saveVaultEnvelopeToStorage(envelope);
      setVaultEnvelope(envelope);
      setVaultEntries(nextEntries);

      const updatedAccounts = rankAccounts(
        accounts.map((acc) =>
          acc.id === target.id
            ? {
                ...acc,
                username: draft.username,
                password: draft.newPassword,
                totpSecret: draft.totpSecret,
                status: 'secured' as const,
                mfaConfigured: draft.mfaMethod,
                updatedAt: entry.stagedAt,
              }
            : acc,
        ),
      );
      setAccounts(updatedAccounts);

      const nextPending = updatedAccounts.find((a) => a.status !== 'secured');
      setActiveAccountId(nextPending?.id ?? null);

      const remaining = updatedAccounts.filter((a) => a.status !== 'secured').length;
      const securedSafe = sanitizeForConcierge({ ...target, status: 'secured' });
      const nextSafe = nextPending ? sanitizeForConcierge(nextPending) : undefined;

      setMessages((prev) => [
        ...prev,
        buildAccountSecuredMessage(securedSafe, draft.mfaMethod, nextSafe, remaining),
      ]);
      notify(`${target.serviceName} encrypted & staged locally`);
    },
    [accounts, notify],
  );

  const handleSaveAndNext = useCallback(
    async (draft: UpgradeDraft) => {
      if (isVaultUnlocked && vaultKey && vaultSalt) {
        setVaultBusy(true);
        try {
          await commitDraftToVault(draft, vaultKey, vaultSalt, vaultEntries);
        } catch (err) {
          notify(err instanceof Error ? err.message : 'Failed to encrypt credential');
        } finally {
          setVaultBusy(false);
        }
      } else {
        setVaultError(null);
        setPendingDraft(draft);
      }
    },
    [commitDraftToVault, isVaultUnlocked, notify, vaultEntries, vaultKey, vaultSalt],
  );

  const handleCreateVault = useCallback(
    async (passphrase: string) => {
      setVaultBusy(true);
      setVaultError(null);
      try {
        const { envelope, key, salt } = await encryptVault([], passphrase);
        saveVaultEnvelopeToStorage(envelope);
        setVaultEnvelope(envelope);
        setVaultKey(key);
        setVaultSalt(salt);
        setVaultEntries([]);

        if (pendingDraft) {
          const draft = pendingDraft;
          setPendingDraft(null);
          await commitDraftToVault(draft, key, salt, []);
        } else {
          notify('Encrypted local Staging Vault initialized');
        }
      } catch (err) {
        setVaultError(err instanceof Error ? err.message : 'Failed to create vault');
      } finally {
        setVaultBusy(false);
      }
    },
    [commitDraftToVault, notify, pendingDraft],
  );

  const handleUnlockVault = useCallback(
    async (passphrase: string) => {
      if (!vaultEnvelope) return;
      setVaultBusy(true);
      setVaultError(null);
      try {
        const { entries, key, salt } = await decryptVault(vaultEnvelope, passphrase);
        setVaultKey(key);
        setVaultSalt(salt);
        setVaultEntries(entries);

        if (pendingDraft) {
          const draft = pendingDraft;
          setPendingDraft(null);
          await commitDraftToVault(draft, key, salt, entries);
        } else {
          notify('Staging Vault unlocked');
        }
      } catch (err) {
        setVaultError(
          err instanceof Error ? err.message : 'Incorrect vault passphrase.',
        );
      } finally {
        setVaultBusy(false);
      }
    },
    [commitDraftToVault, notify, pendingDraft, vaultEnvelope],
  );

  const handleLockVault = useCallback(() => {
    setVaultKey(null);
    setVaultSalt(null);
    setVaultEntries([]);
    setVaultError(null);
    notify('Staging Vault locked — decrypted key cleared from memory');
  }, [notify]);

  const handleWipeVault = useCallback(() => {
    wipeVaultFromStorage();
    setVaultEnvelope(null);
    setVaultKey(null);
    setVaultSalt(null);
    setVaultEntries([]);
    setVaultError(null);
    notify('Staging Vault permanently wiped');
  }, [notify]);

  const handleSkipAccount = useCallback(() => {
    if (!activeAccount) return;
    const updated = rankAccounts(
      accounts.map((acc) =>
        acc.id === activeAccount.id ? { ...acc, status: 'skipped' as const } : acc,
      ),
    );
    setAccounts(updated);
    const next = updated.find((a) => a.id !== activeAccount.id && a.status !== 'secured');
    setActiveAccountId(next?.id ?? null);
    if (next) {
      setMessages((prev) => [...prev, buildAccountFocusMessage(sanitizeForConcierge(next))]);
    }
  }, [accounts, activeAccount]);

  const handleSendUserMessage = useCallback(
    (text: string) => {
      const userMsg: ChatMessage = {
        id: randomId('msg'),
        role: 'user',
        text,
        timestamp: new Date().toISOString(),
      };

      // Strictly pass ONLY sanitized non-secret summaries across the privacy boundary
      const safeSummaries = sanitizeAllForConcierge(accounts);
      const safeActive = activeAccount ? sanitizeForConcierge(activeAccount) : undefined;
      const reply = respondToUserMessage(text, safeSummaries, safeActive);

      setMessages((prev) => [...prev, userMsg, reply.message]);

      if (reply.action) {
        switch (reply.action.type) {
          case 'focus_account':
            setActiveAccountId(reply.action.accountId);
            break;
          case 'skip_current':
            handleSkipAccount();
            break;
          case 'open_breach_check':
            setView('queue');
            break;
          case 'open_vault':
            setView('vault');
            break;
          case 'open_privacy_sheet':
            setPrivacyOpen(true);
            break;
        }
      }
    },
    [accounts, activeAccount, handleSkipAccount],
  );

  const pendingCount = accounts.length - securedCount;
  const vaultCount = isVaultUnlocked ? vaultEntries.length : (vaultEnvelope?.entryCount ?? 0);

  return (
    <div className="app-shell">
      {/* Persistent Editorial Topbar with Live Local-Only Privacy Pill */}
      <header className="topbar">
        <button
          type="button"
          className="brand-lockup"
          onClick={() => setView('onboarding')}
          aria-label="Alfred Home and Onboarding"
        >
          <span className="brand-wordmark">Alfred</span>
          <span className="brand-subtitle">Concierge</span>
        </button>

        <button
          type="button"
          className="privacy-pill"
          onClick={() => setPrivacyOpen(true)}
          data-testid="privacy-pill-btn"
          aria-label="Open Local-Only Privacy Ledger"
        >
          <ShieldCheck size={14} />
          <span>Local-Only</span>
          <span className="privacy-pill-count" data-testid="privacy-event-count">
            · {networkEvents.length}
          </span>
        </button>
      </header>

      {/* Main Content */}
      <main className="main-viewport">
        {view === 'onboarding' && (
          <OnboardingView
            onImportCsvText={(csv) => handleImportCsvText(csv, false)}
            onQuickPickStart={handleQuickPickStart}
            onStartDemo={handleStartDemo}
            importError={importError}
          />
        )}

        {view === 'chat' && (
          <ChatView
            messages={messages}
            activeAccount={activeAccount}
            totalAccounts={accounts.length}
            securedCount={securedCount}
            onSendUserMessage={handleSendUserMessage}
            onSaveAndNext={handleSaveAndNext}
            onSkipAccount={handleSkipAccount}
            onGoToOnboarding={() => setView('onboarding')}
            onGoToVault={() => setView('vault')}
            onNotify={notify}
          />
        )}

        {view === 'queue' && (
          <QueueView
            accounts={accounts}
            hibpChecking={hibpChecking}
            hibpProgress={hibpProgress}
            hibpError={hibpError}
            onRunHibpCheck={handleRunHibpCheck}
            onImportCsvText={(csv) => handleImportCsvText(csv, true)}
            onQuickAddDomain={handleQuickAddDomain}
            onSelectAccount={handleSelectAccountFromQueue}
          />
        )}

        {view === 'vault' && (
          <VaultView
            envelope={vaultEnvelope}
            isUnlocked={isVaultUnlocked}
            entries={vaultEntries}
            busy={vaultBusy}
            error={vaultError}
            onCreateVault={handleCreateVault}
            onUnlockVault={handleUnlockVault}
            onLockVault={handleLockVault}
            onWipeVault={handleWipeVault}
            onNotify={notify}
          />
        )}
      </main>

      {/* Bottom Tab Navigation */}
      <nav className="bottom-nav" aria-label="Primary navigation">
        <button
          type="button"
          className={`nav-item ${view === 'chat' ? 'active' : ''}`}
          onClick={() => setView('chat')}
          data-testid="nav-chat"
        >
          <MessageSquare size={19} />
          <span>Chat</span>
        </button>

        <button
          type="button"
          className={`nav-item ${view === 'queue' ? 'active' : ''}`}
          onClick={() => setView('queue')}
          data-testid="nav-queue"
        >
          <ListChecks size={19} />
          <span>Queue</span>
          {pendingCount > 0 && <span className="nav-badge">{pendingCount}</span>}
        </button>

        <button
          type="button"
          className={`nav-item ${view === 'vault' ? 'active' : ''}`}
          onClick={() => setView('vault')}
          data-testid="nav-vault"
        >
          <Lock size={19} />
          <span>Vault</span>
          {vaultCount > 0 && <span className="nav-badge">{vaultCount}</span>}
        </button>
      </nav>

      {/* Live Local-Only Privacy Sheet */}
      <PrivacySheet
        open={privacyOpen}
        onClose={() => setPrivacyOpen(false)}
        events={networkEvents}
      />

      {/* Inline Vault Passphrase Prompt when saving from Chat */}
      <VaultPassphraseModal
        open={pendingDraft !== null}
        mode={vaultEnvelope ? 'unlock' : 'create'}
        busy={vaultBusy}
        error={vaultError}
        onClose={() => {
          setPendingDraft(null);
          setVaultError(null);
        }}
        onSubmit={vaultEnvelope ? handleUnlockVault : handleCreateVault}
      />

      {/* Toast */}
      {toast && (
        <div className="toast" role="status" aria-live="polite" data-testid="toast">
          {toast}
        </div>
      )}
    </div>
  );
}

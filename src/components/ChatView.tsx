import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Send, Sparkles, ArrowRight } from 'lucide-react';
import type { AccountRecord, ChatMessage } from '../types';
import { AccountUpgradeCard, type UpgradeDraft } from './AccountUpgradeCard';

interface ChatViewProps {
  messages: ChatMessage[];
  activeAccount?: AccountRecord;
  totalAccounts: number;
  securedCount: number;
  onSendUserMessage: (text: string) => void;
  onSaveAndNext: (draft: UpgradeDraft) => void;
  onSkipAccount: () => void;
  onGoToOnboarding: () => void;
  onGoToVault: () => void;
  onNotify: (message: string) => void;
}

export function ChatView({
  messages,
  activeAccount,
  totalAccounts,
  securedCount,
  onSendUserMessage,
  onSaveAndNext,
  onSkipAccount,
  onGoToOnboarding,
  onGoToVault,
  onNotify,
}: ChatViewProps) {
  const [input, setInput] = useState('');
  const latestMessageRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    latestMessageRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }, [messages.length, activeAccount?.id]);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = input.trim();
    if (!trimmed) return;
    onSendUserMessage(trimmed);
    setInput('');
  };

  if (totalAccounts === 0) {
    return (
      <div className="view-container" data-testid="chat-empty-state">
        <div className="card" style={{ textAlign: 'center', padding: '28px 18px' }}>
          <Sparkles size={26} color="var(--emerald)" style={{ marginBottom: '10px' }} />
          <h2 className="serif-heading" style={{ marginBottom: '8px' }}>
            Ready when you are
          </h2>
          <p className="muted-copy" style={{ marginBottom: '16px' }}>
            Import your password CSV, quick-pick critical accounts, or launch Demo Mode to start
            working through upgrades with Alfred.
          </p>
          <button type="button" className="btn btn-primary" onClick={onGoToOnboarding}>
            Get Started
            <ArrowRight size={15} />
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="chat-layout" data-testid="chat-view">
      <div className="chat-thread" role="log" aria-live="polite">
        {messages.map((msg, idx) => (
          <div
            key={msg.id}
            ref={idx === messages.length - 1 ? latestMessageRef : undefined}
            className={`chat-bubble ${msg.role}`}
          >
            {msg.role === 'alfred' && (
              <div className="chat-sender">
                <span>Alfred</span>
                <span style={{ fontFamily: 'var(--font-sans)', fontSize: '0.7rem', fontWeight: 500, color: 'var(--ink-tertiary)' }}>
                  · {securedCount}/{totalAccounts} secured
                </span>
              </div>
            )}
            <div>{msg.text}</div>
            {msg.chips && msg.chips.length > 0 && (
              <div className="chat-chips">
                {msg.chips.map((chip) => (
                  <button
                    key={chip}
                    type="button"
                    className="chip-btn"
                    onClick={() => onSendUserMessage(chip)}
                  >
                    {chip}
                  </button>
                ))}
              </div>
            )}
          </div>
        ))}

        {activeAccount ? (
          <AccountUpgradeCard
            account={activeAccount}
            onSaveAndNext={onSaveAndNext}
            onSkip={onSkipAccount}
            onNotify={onNotify}
          />
        ) : (
          <div className="card" data-testid="all-accounts-secured-card">
            <p className="eyebrow">Queue Complete</p>
            <h3 className="serif-heading" style={{ marginBottom: '6px' }}>
              All {totalAccounts} accounts secured
            </h3>
            <p className="muted-copy" style={{ marginBottom: '14px' }}>
              Your upgraded passwords and TOTP secrets are safely encrypted inside your local
              Staging Vault. Export them to Bitwarden, 1Password, or Google Password Manager.
            </p>
            <button type="button" className="btn btn-primary btn-full" onClick={onGoToVault}>
              Open Encrypted Staging Vault
              <ArrowRight size={15} />
            </button>
          </div>
        )}
      </div>

      <form className="chat-composer" onSubmit={handleSubmit}>
        <label htmlFor="alfred-chat-input" className="sr-only">
          Ask Alfred
        </label>
        <input
          id="alfred-chat-input"
          data-testid="chat-composer-input"
          type="text"
          placeholder="Ask Alfred (e.g. Why this first? Split-screen tips)…"
          value={input}
          onChange={(e) => setInput(e.target.value)}
        />
        <button
          type="submit"
          className="chat-send-btn"
          disabled={!input.trim()}
          aria-label="Send message to Alfred"
          data-testid="chat-send-btn"
        >
          <Send size={16} />
        </button>
      </form>
    </div>
  );
}

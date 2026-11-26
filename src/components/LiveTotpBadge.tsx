import { useEffect, useState } from 'react';
import { Check, Copy, Clock } from 'lucide-react';
import { generateTotpCode } from '../security/totp';

interface LiveTotpBadgeProps {
  secretOrUri: string;
  onCopy?: (code: string) => void;
  compact?: boolean;
}

export function LiveTotpBadge({ secretOrUri, onCopy, compact = false }: LiveTotpBadgeProps) {
  const [code, setCode] = useState<string>('');
  const [remaining, setRemaining] = useState<number>(30);
  const [period, setPeriod] = useState<number>(30);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let cancelled = false;

    const refresh = async () => {
      try {
        const res = await generateTotpCode(secretOrUri, Date.now());
        if (!cancelled) {
          setCode(res.code);
          setRemaining(res.remainingSeconds);
          setPeriod(res.period);
          setError(null);
        }
      } catch (err) {
        if (!cancelled) {
          setCode('');
          setError(err instanceof Error ? err.message : 'Invalid TOTP secret');
        }
      }
    };

    void refresh();
    const interval = window.setInterval(() => {
      void refresh();
    }, 1000);

    return () => {
      cancelled = true;
      window.clearInterval(interval);
    };
  }, [secretOrUri]);

  if (error) {
    return (
      <div className="error-banner" role="alert">
        {error}
      </div>
    );
  }

  const formattedCode =
    code.length === 6
      ? `${code.slice(0, 3)} ${code.slice(3)}`
      : code.length === 8
        ? `${code.slice(0, 4)} ${code.slice(4)}`
        : code || '--- ---';

  const progressPct = Math.max(0, Math.min(100, (remaining / period) * 100));

  const handleCopy = async () => {
    if (!code) return;
    try {
      await navigator.clipboard.writeText(code);
    } catch {
      // Clipboard fallback ignored in restricted headless contexts
    }
    setCopied(true);
    onCopy?.(code);
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
      <div className="totp-live-display" data-testid="live-totp-display">
        <div>
          <div className="vault-cred-label">Live 2FA Code (RFC 6238)</div>
          <div
            className="totp-code"
            data-testid="live-totp-code"
            style={compact ? { fontSize: '1.2rem' } : undefined}
          >
            {formattedCode}
          </div>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <span className="totp-timer" aria-label={`Refreshes in ${remaining} seconds`}>
            <Clock size={12} style={{ verticalAlign: '-2px', marginRight: '3px' }} />
            {remaining}s
          </span>
          <button
            type="button"
            className="btn btn-soft btn-sm"
            onClick={handleCopy}
            aria-label="Copy 6-digit TOTP code"
          >
            {copied ? <Check size={14} /> : <Copy size={14} />}
            {copied ? 'Copied' : 'Copy'}
          </button>
        </div>
      </div>
      <div className="totp-progress-track" aria-hidden="true">
        <div className="totp-progress-fill" style={{ width: `${progressPct}%` }} />
      </div>
    </div>
  );
}

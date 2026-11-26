export type AccountCategory =
  | 'email'
  | 'financial'
  | 'cloud'
  | 'shopping'
  | 'work'
  | 'social'
  | 'other';

export type RiskTier = 'critical' | 'high' | 'medium' | 'low' | 'secured';

export type AccountStatus = 'pending' | 'in_progress' | 'secured' | 'skipped';

export type MfaMethod = 'passkey' | 'totp' | 'sms' | 'security_key' | 'none';

export type PasskeySupport = 'full' | 'partial' | 'none';

export type CsvImportFormat =
  | 'google'
  | 'chrome'
  | 'safari'
  | 'firefox'
  | 'bitwarden'
  | 'generic';

export interface ServicePlaybook {
  id: string;
  name: string;
  domains: string[];
  androidPackages?: string[];
  category: AccountCategory;
  criticality: 'critical' | 'high' | 'medium' | 'standard';
  passwordChangeUrl: string;
  mfaSetupUrl: string;
  passkeySupport: PasskeySupport;
  passkeyNote: string;
  mfaOptions: MfaMethod[];
  recommendedMfa: MfaMethod;
  conciergeTip: string;
  quickPick?: boolean;
}

/**
 * Full sensitive account record — strictly on-device in memory only.
 * NEVER pass this type into concierge chat payloads or outbound network calls.
 */
export interface AccountRecord {
  id: string;
  serviceName: string;
  domain: string;
  rawUrl: string;
  androidPackage?: string;
  username: string;
  password: string;
  totpSecret?: string;
  notes?: string;
  source: 'csv' | 'quick-pick' | 'demo' | 'manual';
  category: AccountCategory;
  playbookId?: string;
  zxcvbnScore: 0 | 1 | 2 | 3 | 4;
  crackTimeDisplay: string;
  passwordFeedback?: string;
  passwordLength: number;
  hasPassword: boolean;
  reuseGroupId?: string;
  reuseCount: number;
  breachChecked: boolean;
  breachCount: number;
  riskScore: number;
  riskTier: RiskTier;
  riskReasons: string[];
  status: AccountStatus;
  mfaConfigured?: MfaMethod;
  updatedAt?: string;
}

/**
 * Sanitized non-secret account summary — the ONLY account representation
 * allowed across the privacy firewall into the Alfred concierge engine.
 */
export interface SafeAccountSummary {
  readonly id: string;
  readonly serviceName: string;
  readonly domain: string;
  readonly category: AccountCategory;
  readonly playbookId?: string;
  readonly zxcvbnScore: 0 | 1 | 2 | 3 | 4;
  readonly crackTimeDisplay: string;
  readonly passwordLength: number;
  readonly hasPassword: boolean;
  readonly reuseCount: number;
  readonly breachChecked: boolean;
  readonly breachCount: number;
  readonly riskScore: number;
  readonly riskTier: RiskTier;
  readonly riskReasons: readonly string[];
  readonly status: AccountStatus;
  readonly mfaConfigured?: MfaMethod;
  readonly supportsPasskey: PasskeySupport;
  readonly recommendedMfa: MfaMethod;
}

/**
 * Upgraded credential staged inside the AES-256-GCM encrypted local vault.
 */
export interface StagedCredential {
  id: string;
  accountId: string;
  serviceName: string;
  domain: string;
  url: string;
  username: string;
  password: string;
  totpSecret?: string;
  mfaMethod: MfaMethod;
  notes?: string;
  stagedAt: string;
}

export interface VaultEnvelope {
  version: 1;
  kdf: 'PBKDF2-SHA256';
  iterations: 310000;
  cipher: 'AES-256-GCM';
  saltB64: string;
  ivB64: string;
  ciphertextB64: string;
  entryCount: number;
  updatedAt: string;
}

export interface NetworkEvent {
  id: string;
  timestamp: string;
  kind: 'hibp-range';
  method: 'GET';
  url: string;
  headers: Record<string, string>;
  prefixSent: string;
  status: number | 'error';
  summary: string;
  secretsTransmitted: 0;
}

export type AppView = 'onboarding' | 'chat' | 'queue' | 'vault';

export interface ChatMessage {
  id: string;
  role: 'alfred' | 'user';
  text: string;
  timestamp: string;
  accountId?: string;
  chips?: string[];
}

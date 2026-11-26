import type { StagedCredential, VaultEnvelope } from '../types';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  getWebCrypto,
  randomBytes,
  toArrayBufferBytes,
  utf8ToBytes,
} from './cryptoUtils';

export const VAULT_STORAGE_KEY = 'alfred.staging_vault.v1';
export const VAULT_PBKDF2_ITERATIONS = 310_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;

export interface VaultPayload {
  version: 1;
  entries: StagedCredential[];
}

export async function deriveVaultKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  if (!passphrase || passphrase.length < 1) {
    throw new Error('Vault passphrase cannot be empty.');
  }
  const cryptoApi = getWebCrypto();
  const keyMaterial = await cryptoApi.subtle.importKey(
    'raw',
    utf8ToBytes(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  );

  return cryptoApi.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: toArrayBufferBytes(salt),
      iterations: VAULT_PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/**
 * Encrypts staged credentials with AES-256-GCM + PBKDF2-SHA256 (310,000 rounds).
 * Always generates a fresh 12-byte random IV per encryption call.
 */
export async function encryptVault(
  entries: StagedCredential[],
  passphrase: string,
  existingSalt?: Uint8Array,
): Promise<{ envelope: VaultEnvelope; key: CryptoKey; salt: Uint8Array }> {
  const salt = existingSalt ?? randomBytes(SALT_BYTES);
  const key = await deriveVaultKey(passphrase, salt);
  const envelope = await encryptVaultWithKey(entries, key, salt);
  return { envelope, key, salt };
}

/**
 * Re-encrypts vault entries using an already-derived in-memory non-extractable CryptoKey
 * with a brand-new random 12-byte IV.
 */
export async function encryptVaultWithKey(
  entries: StagedCredential[],
  key: CryptoKey,
  salt: Uint8Array,
): Promise<VaultEnvelope> {
  const cryptoApi = getWebCrypto();
  const iv = randomBytes(IV_BYTES);
  const payload: VaultPayload = { version: 1, entries };
  const plaintext = utf8ToBytes(JSON.stringify(payload));

  const ciphertextBuffer = await cryptoApi.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    plaintext,
  );

  return {
    version: 1,
    kdf: 'PBKDF2-SHA256',
    iterations: VAULT_PBKDF2_ITERATIONS,
    cipher: 'AES-256-GCM',
    saltB64: bytesToBase64(salt),
    ivB64: bytesToBase64(iv),
    ciphertextB64: bytesToBase64(new Uint8Array(ciphertextBuffer)),
    entryCount: entries.length,
    updatedAt: new Date().toISOString(),
  };
}

/**
 * Decrypts and authenticates an encrypted vault envelope.
 * Throws if passphrase is wrong or ciphertext/IV was tampered with.
 */
export async function decryptVault(
  envelope: VaultEnvelope,
  passphrase: string,
): Promise<{ entries: StagedCredential[]; key: CryptoKey; salt: Uint8Array }> {
  if (envelope.version !== 1 || envelope.cipher !== 'AES-256-GCM') {
    throw new Error('Unsupported vault format.');
  }
  const salt = base64ToBytes(envelope.saltB64);
  const iv = base64ToBytes(envelope.ivB64);
  const ciphertext = base64ToBytes(envelope.ciphertextB64);

  const key = await deriveVaultKey(passphrase, salt);
  const cryptoApi = getWebCrypto();

  let decryptedBuffer: ArrayBuffer;
  try {
    decryptedBuffer = await cryptoApi.subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      ciphertext,
    );
  } catch {
    throw new Error('Incorrect vault passphrase or corrupted vault data.');
  }

  let parsed: VaultPayload;
  try {
    parsed = JSON.parse(bytesToUtf8(new Uint8Array(decryptedBuffer))) as VaultPayload;
  } catch {
    throw new Error('Vault payload integrity check failed.');
  }

  if (!parsed || parsed.version !== 1 || !Array.isArray(parsed.entries)) {
    throw new Error('Vault payload schema invalid.');
  }

  return { entries: parsed.entries, key, salt };
}

export function loadVaultEnvelopeFromStorage(): VaultEnvelope | null {
  if (typeof window === 'undefined' || !window.localStorage) return null;
  const raw = window.localStorage.getItem(VAULT_STORAGE_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as VaultEnvelope;
    if (parsed && parsed.version === 1 && parsed.ciphertextB64 && parsed.ivB64 && parsed.saltB64) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

export function saveVaultEnvelopeToStorage(envelope: VaultEnvelope): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  window.localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(envelope));
}

export function wipeVaultFromStorage(): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  window.localStorage.removeItem(VAULT_STORAGE_KEY);
}

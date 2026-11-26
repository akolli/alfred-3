import { describe, expect, it } from 'vitest';
import {
  decryptVault,
  encryptVault,
  encryptVaultWithKey,
  VAULT_PBKDF2_ITERATIONS,
} from '../../src/security/vault';
import { base64ToBytes, bytesToBase64 } from '../../src/security/cryptoUtils';
import type { StagedCredential } from '../../src/types';

const SAMPLE_ENTRIES: StagedCredential[] = [
  {
    id: 'cred_1',
    accountId: 'acc_1',
    serviceName: 'Google / Gmail',
    domain: 'google.com',
    url: 'https://accounts.google.com',
    username: 'vault.canary.user@example.test',
    password: 'CANARY_VAULT_SECRET_#9876!',
    totpSecret: 'JBSWY3DPEHPK3PXP',
    mfaMethod: 'passkey',
    stagedAt: '2026-11-26T08:00:00.000Z',
  },
];

describe('AES-256-GCM + PBKDF2-SHA256 (310k rounds) Staging Vault', () => {
  it('encrypts with 310,000 PBKDF2 rounds and decrypts cleanly with correct passphrase', async () => {
    const { envelope } = await encryptVault(SAMPLE_ENTRIES, 'Correct-Horse-Vault-99!');

    expect(envelope.version).toBe(1);
    expect(envelope.kdf).toBe('PBKDF2-SHA256');
    expect(envelope.iterations).toBe(310_000);
    expect(VAULT_PBKDF2_ITERATIONS).toBe(310_000);
    expect(envelope.cipher).toBe('AES-256-GCM');
    expect(envelope.entryCount).toBe(1);

    // Ciphertext must NEVER contain plaintext secrets
    const serializedEnvelope = JSON.stringify(envelope);
    expect(serializedEnvelope).not.toContain('CANARY_VAULT_SECRET_#9876!');
    expect(serializedEnvelope).not.toContain('vault.canary.user@example.test');
    expect(serializedEnvelope).not.toContain('JBSWY3DPEHPK3PXP');

    const { entries } = await decryptVault(envelope, 'Correct-Horse-Vault-99!');
    expect(entries).toEqual(SAMPLE_ENTRIES);
  }, 20_000);

  it('generates a fresh unique 12-byte IV on every encryption write', async () => {
    const { envelope: env1, key, salt } = await encryptVault(SAMPLE_ENTRIES, 'Unique-IV-Passphrase-42!');
    const env2 = await encryptVaultWithKey(SAMPLE_ENTRIES, key, salt);

    expect(base64ToBytes(env1.ivB64).length).toBe(12);
    expect(base64ToBytes(env2.ivB64).length).toBe(12);
    expect(env1.ivB64).not.toBe(env2.ivB64);
    expect(env1.ciphertextB64).not.toBe(env2.ciphertextB64);
  }, 20_000);

  it('rejects wrong passphrase via AES-GCM authentication failure', async () => {
    const { envelope } = await encryptVault(SAMPLE_ENTRIES, 'Right-Passphrase-2026!');
    await expect(decryptVault(envelope, 'Wrong-Passphrase-2026!')).rejects.toThrow(
      /Incorrect vault passphrase/i,
    );
  }, 20_000);

  it('rejects tampered ciphertext (single-bit flip)', async () => {
    const { envelope } = await encryptVault(SAMPLE_ENTRIES, 'Tamper-Test-Passphrase-2026!');
    const bytes = base64ToBytes(envelope.ciphertextB64);
    bytes[0] = bytes[0] ^ 0x01; // flip 1 bit
    const tampered = { ...envelope, ciphertextB64: bytesToBase64(bytes) };

    await expect(decryptVault(tampered, 'Tamper-Test-Passphrase-2026!')).rejects.toThrow(
      /Incorrect vault passphrase or corrupted/i,
    );
  }, 20_000);

  it('rejects tampered IV', async () => {
    const { envelope } = await encryptVault(SAMPLE_ENTRIES, 'Tamper-IV-Passphrase-2026!');
    const ivBytes = base64ToBytes(envelope.ivB64);
    ivBytes[ivBytes.length - 1] = ivBytes[ivBytes.length - 1] ^ 0xff;
    const tampered = { ...envelope, ivB64: bytesToBase64(ivBytes) };

    await expect(decryptVault(tampered, 'Tamper-IV-Passphrase-2026!')).rejects.toThrow();
  }, 20_000);
});

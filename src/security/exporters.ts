import type { StagedCredential } from '../types';
import { buildOtpAuthUri } from './totp';

function escapeCsvCell(value: string): string {
  const str = value ?? '';
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function buildSafeOtpUri(entry: StagedCredential): string {
  if (!entry.totpSecret) return '';
  try {
    return buildOtpAuthUri({
      serviceName: entry.serviceName,
      username: entry.username,
      secretOrUri: entry.totpSecret,
    });
  } catch {
    return entry.totpSecret;
  }
}

/**
 * Exports staged credentials as official Bitwarden JSON import format (including TOTP!).
 */
export function exportBitwardenJson(entries: StagedCredential[]): string {
  const payload = {
    encrypted: false,
    folders: [
      {
        id: 'alfred-upgraded',
        name: 'Alfred Upgraded',
      },
    ],
    items: entries.map((entry) => ({
      id: entry.id,
      organizationId: null,
      folderId: 'alfred-upgraded',
      type: 1, // Login
      reprompt: 0,
      name: entry.serviceName,
      notes: [
        entry.notes,
        `Upgraded via Alfred (${entry.mfaMethod !== 'none' ? `2FA: ${entry.mfaMethod}` : 'password rotated'}) on ${entry.stagedAt.slice(0, 10)}`,
      ]
        .filter(Boolean)
        .join('\n'),
      favorite: false,
      login: {
        uris: [
          {
            match: null,
            uri: entry.url || `https://${entry.domain}`,
          },
        ],
        username: entry.username,
        password: entry.password,
        totp: entry.totpSecret ? buildSafeOtpUri(entry) : null,
      },
    })),
  };

  return JSON.stringify(payload, null, 2);
}

/**
 * Exports staged credentials in 1Password CSV format (with OTPAuth column for TOTP secrets).
 */
export function exportOnePasswordCsv(entries: StagedCredential[]): string {
  const header = ['Title', 'Website', 'Username', 'Password', 'OTPAuth', 'Notes'];
  const rows = entries.map((entry) => [
    entry.serviceName,
    entry.url || `https://${entry.domain}`,
    entry.username,
    entry.password,
    buildSafeOtpUri(entry),
    [
      entry.notes,
      entry.mfaMethod !== 'none' ? `MFA: ${entry.mfaMethod}` : '',
    ]
      .filter(Boolean)
      .join(' · '),
  ]);

  return [header, ...rows].map((row) => row.map(escapeCsvCell).join(',')).join('\r\n');
}

/**
 * Exports staged credentials in Google Password Manager / Chrome CSV import format.
 */
export function exportGooglePasswordManagerCsv(entries: StagedCredential[]): string {
  const header = ['name', 'url', 'username', 'password', 'note'];
  const rows = entries.map((entry) => [
    entry.serviceName,
    entry.url || `https://${entry.domain}`,
    entry.username,
    entry.password,
    [
      entry.notes,
      entry.mfaMethod !== 'none' ? `2FA configured: ${entry.mfaMethod}` : '',
      entry.totpSecret ? `TOTP URI: ${buildSafeOtpUri(entry)}` : '',
    ]
      .filter(Boolean)
      .join(' | '),
  ]);

  return [header, ...rows].map((row) => row.map(escapeCsvCell).join(',')).join('\r\n');
}

export function triggerLocalDownload(content: string, filename: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

import type { CsvImportFormat } from '../types';
import {
  findPlaybookByAndroidPackage,
  findPlaybookByDomain,
} from '../data/playbooks';

export interface ParsedCsvAccount {
  serviceName: string;
  domain: string;
  rawUrl: string;
  androidPackage?: string;
  username: string;
  password: string;
  totpSecret?: string;
  notes?: string;
}

export interface CsvImportResult {
  format: CsvImportFormat;
  accounts: ParsedCsvAccount[];
  skippedRows: number;
}

/**
 * RFC 4180 compliant CSV parser (handles BOM, CRLF/LF, quoted commas, escaped quotes, multiline fields).
 */
export function parseCsvRows(rawText: string): string[][] {
  const text = rawText.replace(/^\uFEFF/, '');
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];

    if (inQuotes) {
      if (ch === '"') {
        const next = text[i + 1];
        if (next === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      if (text[i + 1] === '\n') {
        i++;
      }
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else if (ch === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }

  return rows.filter((r) => r.some((cell) => cell.trim().length > 0));
}

function titleCase(str: string): string {
  return str
    .replace(/[-_]+/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .trim();
}

/**
 * Resolves `android://hash@com.package.name/` or standard http(s) URLs into clean domain, package, and service name.
 */
export function normalizeServiceLocation(
  rawUrl: string,
  rawName: string,
): { domain: string; serviceName: string; androidPackage?: string; normalizedUrl: string } {
  const trimmedUrl = (rawUrl || '').trim();
  const trimmedName = (rawName || '').trim();

  // Handle Google Password Manager Android app entries: android://signatureHash@com.package.name/
  if (trimmedUrl.toLowerCase().startsWith('android://')) {
    const afterScheme = trimmedUrl.slice('android://'.length).replace(/\/+$/, '');
    const atIndex = afterScheme.lastIndexOf('@');
    const pkg = (atIndex >= 0 ? afterScheme.slice(atIndex + 1) : afterScheme)
      .split('/')[0]
      .trim()
      .toLowerCase();

    const matchedPlaybook = findPlaybookByAndroidPackage(pkg);
    if (matchedPlaybook) {
      return {
        domain: matchedPlaybook.domains[0],
        serviceName: matchedPlaybook.name,
        androidPackage: pkg,
        normalizedUrl: `https://${matchedPlaybook.domains[0]}`,
      };
    }

    // Reverse-DNS fallback: com.acme.mobile -> acme.com
    const parts = pkg.split('.').filter(Boolean);
    let derivedDomain = pkg || 'android-app';
    let derivedName = trimmedName || pkg;
    if (parts.length >= 2) {
      const tld = parts[0];
      const brand = parts[1];
      if (['com', 'org', 'net', 'io', 'co', 'app', 'me', 'ch'].includes(tld)) {
        derivedDomain = `${brand}.${tld}`;
        derivedName = trimmedName && !trimmedName.startsWith('android://') ? trimmedName : titleCase(brand);
      } else {
        derivedDomain = `${parts[0]}.${parts[1]}`;
        derivedName = trimmedName || titleCase(parts[1]);
      }
    }

    return {
      domain: derivedDomain,
      serviceName: derivedName,
      androidPackage: pkg || undefined,
      normalizedUrl: trimmedUrl,
    };
  }

  // Standard web URL or bare hostname
  let domain = '';
  let normalizedUrl = trimmedUrl;
  if (trimmedUrl) {
    try {
      const candidate = /^https?:\/\//i.test(trimmedUrl) ? trimmedUrl : `https://${trimmedUrl}`;
      const parsed = new URL(candidate);
      domain = parsed.hostname.toLowerCase().replace(/^www\./, '');
      normalizedUrl = parsed.origin;
    } catch {
      domain = trimmedUrl.toLowerCase().replace(/^www\./, '').split('/')[0];
    }
  }

  const pb = domain ? findPlaybookByDomain(domain) : undefined;
  if (pb) {
    return {
      domain: pb.domains[0],
      serviceName: pb.name,
      normalizedUrl: normalizedUrl || `https://${pb.domains[0]}`,
    };
  }

  const fallbackName =
    trimmedName ||
    (domain ? titleCase(domain.split('.')[0]) : 'Unnamed Account');

  return {
    domain: domain || 'unknown',
    serviceName: fallbackName,
    normalizedUrl: normalizedUrl || (domain ? `https://${domain}` : ''),
  };
}

function detectFormat(headers: string[]): CsvImportFormat {
  const set = new Set(headers);
  if (set.has('login_uri') || set.has('login_password') || set.has('login_username')) {
    return 'bitwarden';
  }
  if (set.has('httprealm') || set.has('formactionorigin') || set.has('timepasswordchanged')) {
    return 'firefox';
  }
  if (set.has('title') && (set.has('otpauth') || set.has('notes'))) {
    return 'safari';
  }
  if (set.has('name') && set.has('url') && set.has('username') && set.has('password')) {
    return set.has('note') ? 'google' : 'chrome';
  }
  return 'generic';
}

function findColumnIndex(headers: string[], candidates: string[]): number {
  for (const candidate of candidates) {
    const idx = headers.indexOf(candidate);
    if (idx !== -1) return idx;
  }
  return -1;
}

/**
 * Parses password export CSVs from Google Password Manager (with android:// entries),
 * Chrome, Safari, Firefox, and Bitwarden strictly on-device.
 */
export function parsePasswordCsv(csvText: string): CsvImportResult {
  const rows = parseCsvRows(csvText);
  if (rows.length < 2) {
    return { format: 'generic', accounts: [], skippedRows: 0 };
  }

  const rawHeaders = rows[0].map((h) => h.trim().toLowerCase());
  const format = detectFormat(rawHeaders);

  const nameIdx = findColumnIndex(rawHeaders, ['name', 'title', 'service', 'site']);
  const urlIdx = findColumnIndex(rawHeaders, ['url', 'login_uri', 'website', 'origin', 'hostname']);
  const userIdx = findColumnIndex(rawHeaders, ['username', 'login_username', 'user', 'email', 'login']);
  const passIdx = findColumnIndex(rawHeaders, ['password', 'login_password', 'pass']);
  const totpIdx = findColumnIndex(rawHeaders, ['login_totp', 'otpauth', 'totp', 'otp']);
  const notesIdx = findColumnIndex(rawHeaders, ['note', 'notes', 'comment']);
  const typeIdx = findColumnIndex(rawHeaders, ['type']);

  if (urlIdx === -1 && nameIdx === -1 && passIdx === -1) {
    throw new Error(
      'Unrecognized CSV columns. Export from Google Password Manager, Chrome, Safari, Firefox, or Bitwarden.',
    );
  }

  const accounts: ParsedCsvAccount[] = [];
  let skippedRows = 0;

  for (let i = 1; i < rows.length; i++) {
    const cols = rows[i];

    // Bitwarden exports can contain secure notes, cards, and identities — keep logins only.
    if (format === 'bitwarden' && typeIdx !== -1) {
      const rowType = (cols[typeIdx] ?? '').trim().toLowerCase();
      if (rowType && rowType !== 'login') {
        skippedRows++;
        continue;
      }
    }

    const rawName = nameIdx !== -1 ? (cols[nameIdx] ?? '').trim() : '';
    const rawUrl = urlIdx !== -1 ? (cols[urlIdx] ?? '').trim() : '';
    const username = userIdx !== -1 ? (cols[userIdx] ?? '').trim() : '';
    const password = passIdx !== -1 ? (cols[passIdx] ?? '') : '';
    const totpSecret = totpIdx !== -1 ? (cols[totpIdx] ?? '').trim() || undefined : undefined;
    const notes = notesIdx !== -1 ? (cols[notesIdx] ?? '').trim() || undefined : undefined;

    if (!rawUrl && !rawName && !username && !password) {
      skippedRows++;
      continue;
    }

    const { domain, serviceName, androidPackage, normalizedUrl } = normalizeServiceLocation(
      rawUrl,
      rawName,
    );

    accounts.push({
      serviceName,
      domain,
      rawUrl: rawUrl || normalizedUrl,
      androidPackage,
      username,
      password,
      totpSecret,
      notes,
    });
  }

  return { format, accounts, skippedRows };
}

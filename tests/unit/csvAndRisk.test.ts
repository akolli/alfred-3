import { describe, expect, it } from 'vitest';
import { parsePasswordCsv } from '../../src/security/csvParser';
import { buildAccountRecord, rankAccounts } from '../../src/security/riskEngine';
import { generatePassphrase, generateRandomPassword, WORDLIST_SIZE } from '../../src/security/passwordGenerator';
import { PLAYBOOKS } from '../../src/data/playbooks';
import {
  exportBitwardenJson,
  exportGooglePasswordManagerCsv,
  exportOnePasswordCsv,
} from '../../src/security/exporters';
import type { StagedCredential } from '../../src/types';

describe('Playbook Registry, CSV Parser, Risk Engine, CSPRNG & Exporters', () => {
  it('includes 50+ curated security playbooks with valid HTTPS URLs', () => {
    expect(PLAYBOOKS.length).toBeGreaterThanOrEqual(50);
    for (const pb of PLAYBOOKS) {
      expect(pb.passwordChangeUrl.startsWith('https://')).toBe(true);
      expect(pb.mfaSetupUrl.startsWith('https://')).toBe(true);
      expect(pb.domains.length).toBeGreaterThan(0);
    }
  });

  it('parses Google Password Manager CSV including android:// app entries and quoted commas', () => {
    const csv = [
      '\uFEFFname,url,username,password,note',
      'Chase Mobile,android://xYzHash99==@com.chase.sig.android/,alex_bank,WeakPass1,"Primary checking, branch 42"',
      'Unknown Pixel App,android://abcHash==@com.acmecorp.wallet/,alex_acme,WeakPass1,',
      'Google,https://accounts.google.com,alex@gmail.com,WeakPass1,"Note with ""quotes"""',
    ].join('\r\n');

    const res = parsePasswordCsv(csv);
    expect(res.format).toBe('google');
    expect(res.accounts).toHaveLength(3);

    expect(res.accounts[0].serviceName).toBe('Chase');
    expect(res.accounts[0].domain).toBe('chase.com');
    expect(res.accounts[0].androidPackage).toBe('com.chase.sig.android');
    expect(res.accounts[0].notes).toBe('Primary checking, branch 42');

    expect(res.accounts[1].domain).toBe('acmecorp.com');
    expect(res.accounts[1].androidPackage).toBe('com.acmecorp.wallet');

    expect(res.accounts[2].serviceName).toBe('Google / Gmail');
    expect(res.accounts[2].notes).toBe('Note with "quotes"');
  });

  it('parses Safari, Firefox, and Bitwarden CSVs (skipping non-login Bitwarden rows)', () => {
    const safariCsv = [
      'Title,URL,Username,Password,Notes,OTPAuth',
      'GitHub,https://github.com,dev@example.com,pass1234,,otpauth://totp/GitHub:dev?secret=JBSWY3DPEHPK3PXP',
    ].join('\n');
    const safariRes = parsePasswordCsv(safariCsv);
    expect(safariRes.format).toBe('safari');
    expect(safariRes.accounts[0].totpSecret).toContain('JBSWY3DPEHPK3PXP');

    const firefoxCsv = [
      'url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged',
      'https://www.fidelity.com,invest_user,123456,,https://www.fidelity.com,guid-1,1,2,3',
    ].join('\n');
    const firefoxRes = parsePasswordCsv(firefoxCsv);
    expect(firefoxRes.format).toBe('firefox');
    expect(firefoxRes.accounts[0].domain).toBe('fidelity.com');

    const bitwardenCsv = [
      'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp',
      ',0,login,Coinbase,,,0,https://coinbase.com,satoshi,weakpass,JBSWY3DPEHPK3PXP',
      ',0,note,WiFi Code,secret wifi,,0,,,,',
      ',0,card,Visa,,,0,,,,',
    ].join('\n');
    const bwRes = parsePasswordCsv(bitwardenCsv);
    expect(bwRes.format).toBe('bitwarden');
    expect(bwRes.accounts).toHaveLength(1);
    expect(bwRes.skippedRows).toBe(2);
    expect(bwRes.accounts[0].totpSecret).toBe('JBSWY3DPEHPK3PXP');
  });

  it('prioritizes Email and Financial criticality ahead of Social accounts with identical weakness', () => {
    const spotify = buildAccountRecord({
      serviceName: 'Spotify',
      domain: 'spotify.com',
      rawUrl: 'https://spotify.com',
      username: 'u',
      password: 'password123',
      source: 'csv',
    });
    const chase = buildAccountRecord({
      serviceName: 'Chase',
      domain: 'chase.com',
      rawUrl: 'https://chase.com',
      username: 'u',
      password: 'password123',
      source: 'csv',
    });
    const gmail = buildAccountRecord({
      serviceName: 'Google / Gmail',
      domain: 'google.com',
      rawUrl: 'https://accounts.google.com',
      username: 'u',
      password: 'password123',
      source: 'csv',
    });

    const ranked = rankAccounts([spotify, chase, gmail]);
    expect(ranked[0].domain).toBe('google.com');
    expect(ranked[1].domain).toBe('chase.com');
    expect(ranked[2].domain).toBe('spotify.com');
    expect(ranked[0].reuseCount).toBe(3);
  });

  it('generates high-entropy CSPRNG random passwords and Diceware passphrases', () => {
    expect(WORDLIST_SIZE).toBeGreaterThanOrEqual(500);

    const pwd = generateRandomPassword({ length: 24, includeSymbols: true });
    expect(pwd).toHaveLength(24);
    expect(/[a-z]/.test(pwd)).toBe(true);
    expect(/[A-Z]/.test(pwd)).toBe(true);
    expect(/[0-9]/.test(pwd)).toBe(true);
    expect(/[!@#$%^&*\-_=+?]/.test(pwd)).toBe(true);

    const phrase = generatePassphrase({ wordCount: 5, separator: '-' });
    expect(phrase.split('-')).toHaveLength(5);
    expect(/\d{2}/.test(phrase)).toBe(true);
  });

  it('exports Bitwarden JSON (with TOTP), 1Password CSV (with OTPAuth), and Google Password Manager CSV', () => {
    const entries: StagedCredential[] = [
      {
        id: 'cred_1',
        accountId: 'acc_1',
        serviceName: 'GitHub',
        domain: 'github.com',
        url: 'https://github.com',
        username: 'alice@example.com',
        password: 'Strong,Pwd"2026!',
        totpSecret: 'JBSWY3DPEHPK3PXP',
        mfaMethod: 'totp',
        stagedAt: '2026-11-26T08:00:00.000Z',
      },
    ];

    const bw = JSON.parse(exportBitwardenJson(entries));
    expect(bw.encrypted).toBe(false);
    expect(bw.items).toHaveLength(1);
    expect(bw.items[0].login.password).toBe('Strong,Pwd"2026!');
    expect(bw.items[0].login.totp).toContain('otpauth://totp/GitHub');
    expect(bw.items[0].login.totp).toContain('secret=JBSWY3DPEHPK3PXP');

    const onePass = exportOnePasswordCsv(entries);
    expect(onePass).toContain('Title,Website,Username,Password,OTPAuth,Notes');
    expect(onePass).toContain('"Strong,Pwd""2026!"');
    expect(onePass).toContain('otpauth://totp/GitHub');

    const gpm = exportGooglePasswordManagerCsv(entries);
    expect(gpm).toContain('name,url,username,password,note');
    expect(gpm).toContain('https://github.com');
  });
});

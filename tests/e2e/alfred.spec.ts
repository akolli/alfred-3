import { test, expect, type Page, type Route } from '@playwright/test';
import { sha1HexUpper } from '../../src/security/cryptoUtils';

const CANARY_PASSWORD = 'CanaryPixelPassword_7831!';
const CANARY_USERNAME = 'canary.pixel.owner@secret.test';
const CANARY_TOTP = 'JBSWY3DPEHPK3PXP';
const CANARY_VAULT_PASSPHRASE = 'Emerald-Concierge-Vault-2026!';
const CANARY_NOTE = 'CANARY_PIXEL_PRIVATE_NOTE_5512';

interface HibpInterceptRecord {
  url: string;
  prefix: string;
  addPaddingHeader: string | undefined;
}

/**
 * Global network-sniffing route gate:
 * Intercepts EVERY outbound request from the browser.
 * Fails the test immediately if any canary secret (plain, lowercased, URL-encoded, or Base64)
 * appears in URL, headers, or POST payload, OR if any unexpected external host is contacted.
 */
async function installCanaryNetworkGate(
  page: Page,
  canaries: string[],
  options: {
    hibpBreachedHashes?: Record<string, number>;
  } = {},
): Promise<{
  violations: string[];
  hibpRequests: HibpInterceptRecord[];
}> {
  const violations: string[] = [];
  const hibpRequests: HibpInterceptRecord[] = [];

  const encodedCanaries = canaries.flatMap((secret) => {
    const list = [secret, secret.toLowerCase(), encodeURIComponent(secret)];
    try {
      list.push(Buffer.from(secret, 'utf8').toString('base64'));
    } catch {
      // ignore
    }
    return list.filter((s) => s.length >= 4);
  });

  await page.route('**/*', async (route: Route) => {
    const req = route.request();
    const url = req.url();
    const headers = req.headers();
    const postData = req.postData() ?? '';

    const inspectBlob = `${url}\n${JSON.stringify(headers)}\n${postData}`;
    const lowerBlob = inspectBlob.toLowerCase();

    for (const token of encodedCanaries) {
      if (inspectBlob.includes(token) || lowerBlob.includes(token.toLowerCase())) {
        violations.push(`CANARY LEAK DETECTED in ${req.method()} ${url} (matched "${token}")`);
        await route.abort('blockedbyclient');
        return;
      }
    }

    const parsed = new URL(url);

    // Allow local app origin
    if (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost') {
      await route.continue();
      return;
    }

    // Stub Google Fonts cleanly so offline/sandboxed runs stay fast & deterministic
    if (
      parsed.hostname === 'fonts.googleapis.com' ||
      parsed.hostname === 'fonts.gstatic.com'
    ) {
      await route.fulfill({ status: 200, contentType: 'text/css', body: '' });
      return;
    }

    // Mock HIBP k-anonymity range endpoint with strict validation
    if (parsed.hostname === 'api.pwnedpasswords.com' && parsed.pathname.startsWith('/range/')) {
      const prefix = parsed.pathname.slice('/range/'.length);
      const addPaddingHeader = headers['add-padding'];

      if (!/^[0-9A-F]{5}$/.test(prefix)) {
        violations.push(`INVALID HIBP PREFIX: "${prefix}" in ${url}`);
      }
      if (addPaddingHeader !== 'true') {
        violations.push(`MISSING Add-Padding: true header on ${url}`);
      }

      hibpRequests.push({ url, prefix, addPaddingHeader });

      const lines = ['00000000000000000000000000000000000:0'];
      for (const [fullHash, count] of Object.entries(options.hibpBreachedHashes ?? {})) {
        if (fullHash.startsWith(prefix)) {
          lines.push(`${fullHash.slice(5)}:${count}`);
        }
      }
      lines.push('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0');

      await route.fulfill({
        status: 200,
        contentType: 'text/plain',
        body: lines.join('\r\n'),
      });
      return;
    }

    // Any other outbound request is a hard privacy violation
    violations.push(`UNEXPECTED OUTBOUND REQUEST: ${req.method()} ${url}`);
    await route.abort('blockedbyclient');
  });

  return { violations, hibpRequests };
}

test.describe('Alfred Pixel 7 E2E & Global Network-Sniffing Firewall', () => {
  test('Onboarding Demo Mode -> Alfred Chat upgrade + live TOTP -> AES-256-GCM Staging Vault -> Zero leaks', async ({
    page,
  }) => {
    const gate = await installCanaryNetworkGate(page, [
      CANARY_TOTP,
      CANARY_VAULT_PASSPHRASE,
      'Summer2021!',
      'alex.mercer.demo@example.test',
    ]);

    await page.goto('/');
    await expect(page.getByTestId('onboarding-view')).toBeVisible();
    await expect(page.getByTestId('privacy-event-count')).toContainText('0');

    // Launch 1-tap Demo mode (10 synthetic weak/reused accounts)
    await page.getByTestId('demo-mode-btn').click();
    await expect(page.getByTestId('chat-view')).toBeVisible();

    // Email (Google / Gmail) must be ranked #1
    await expect(page.getByTestId('upgrade-service-name')).toHaveText('Google / Gmail');

    // Test CSPRNG Random vs Passphrase toggle
    const initialPassword = (
      await page.getByTestId('generated-password-readout').textContent()
    )?.trim();
    expect(initialPassword?.length).toBeGreaterThanOrEqual(20);

    await page.getByTestId('mode-passphrase-btn').click();
    const passphrase = (
      await page.getByTestId('generated-password-readout').textContent()
    )?.trim();
    expect(passphrase).toContain('-');
    expect(passphrase).not.toBe(initialPassword);

    await page.getByTestId('mode-random-btn').click();

    // Verify direct playbook links are present and point to Google security settings
    await expect(page.getByTestId('password-change-link')).toHaveAttribute(
      'href',
      /myaccount\.google\.com/,
    );
    await expect(page.getByTestId('mfa-setup-link')).toHaveAttribute(
      'href',
      /myaccount\.google\.com/,
    );

    // Enable Authenticator (TOTP) and verify live 6-digit RFC 6238 code renders
    await page.getByTestId('mfa-option-totp').click();
    await page.getByTestId('totp-secret-input').fill(CANARY_TOTP);
    await expect(page.getByTestId('live-totp-code')).toHaveText(/^\d{3}\s\d{3}$/);

    // Save to Staging Vault & Next -> triggers passphrase setup modal
    await page.getByTestId('save-vault-next-btn').click();
    await expect(page.getByTestId('vault-passphrase-modal')).toBeVisible();

    await page.getByTestId('modal-vault-passphrase').fill(CANARY_VAULT_PASSPHRASE);
    await page.getByTestId('modal-vault-confirm').fill(CANARY_VAULT_PASSPHRASE);
    await page.getByTestId('modal-vault-submit').click();

    // Modal closes and Alfred advances to next highest-risk account (Chase!)
    await expect(page.getByTestId('vault-passphrase-modal')).toBeHidden({ timeout: 15_000 });
    await expect(page.getByTestId('upgrade-service-name')).toHaveText('Chase');

    // Ask Alfred a local concierge question
    await page.getByTestId('chat-composer-input').fill('Split-screen tips');
    await page.getByTestId('chat-send-btn').click();
    await expect(page.getByText(/Android Split-Screen tip for Pixel/i)).toBeVisible();

    // Open Live Privacy Sheet -> confirm 0 outbound calls
    await page.getByTestId('privacy-pill-btn').click();
    await expect(page.getByTestId('privacy-zero-events')).toBeVisible();
    await page.getByRole('button', { name: 'Close Privacy Ledger' }).click();

    expect(gate.violations).toEqual([]);
    expect(gate.hibpRequests).toHaveLength(0);
  });

  test('CSV Import (with android:// & canary secrets) -> Explicit HIBP k-Anonymity Check -> Privacy Ledger', async ({
    page,
  }) => {
    const fullHash = await sha1HexUpper(CANARY_PASSWORD);
    const expectedPrefix = fullHash.slice(0, 5);
    const expectedSuffix = fullHash.slice(5);

    const gate = await installCanaryNetworkGate(
      page,
      [CANARY_PASSWORD, CANARY_USERNAME, CANARY_TOTP, CANARY_NOTE, fullHash, expectedSuffix],
      {
        hibpBreachedHashes: {
          [fullHash]: 1337,
        },
      },
    );

    await page.goto('/');

    const csvPayload = [
      'name,url,username,password,note',
      `Chase Mobile,android://sig99==@com.chase.sig.android/,${CANARY_USERNAME},${CANARY_PASSWORD},${CANARY_NOTE}`,
      `Google,https://accounts.google.com,${CANARY_USERNAME},${CANARY_PASSWORD},`,
    ].join('\r\n');

    await page.getByTestId('onboarding-csv-input').setInputFiles({
      name: 'google-passwords.csv',
      mimeType: 'text/csv',
      buffer: Buffer.from(csvPayload, 'utf8'),
    });

    await expect(page.getByTestId('chat-view')).toBeVisible();
    // Zero automatic HIBP requests on CSV import!
    expect(gate.hibpRequests).toHaveLength(0);

    // Go to Queue -> verify Chase android:// resolved cleanly to chase.com
    await page.getByTestId('nav-queue').click();
    await expect(page.getByTestId('queue-view')).toBeVisible();
    await expect(page.getByTestId('queue-item-chase.com')).toBeVisible();
    await expect(page.getByTestId('queue-item-google.com')).toBeVisible();

    // Explicit user-triggered Private Breach Check
    await page.getByTestId('hibp-trigger-btn').click();
    await expect(page.getByTestId('hibp-confirm-panel')).toBeVisible();
    await page.getByTestId('hibp-confirm-run-btn').click();

    // Wait for breach badge to appear and Privacy Pill counter to increment to 1
    await expect(page.getByTestId('privacy-event-count')).toContainText('1');
    await page.getByTestId('queue-filter-breached').click();
    await expect(page.getByTestId('queue-item-google.com')).toBeVisible();
    await expect(page.getByTestId('queue-item-chase.com')).toBeVisible();

    // Verify exact HIBP k-anonymity wire protocol
    expect(gate.hibpRequests).toHaveLength(1);
    expect(gate.hibpRequests[0].prefix).toBe(expectedPrefix);
    expect(gate.hibpRequests[0].addPaddingHeader).toBe('true');

    // Open Privacy Sheet and verify the outbound event is logged with prefix and 0 secrets
    await page.getByTestId('privacy-pill-btn').click();
    await expect(page.getByTestId('privacy-events-list')).toContainText(expectedPrefix);
    await expect(page.getByTestId('privacy-events-list')).toContainText('Secrets sent: 0');

    expect(gate.violations).toEqual([]);
  });

  test('Vault Lock/Unlock, Wrong Passphrase Rejection, Reveal, Live TOTP, 1-Tap Exports, and Wipe', async ({
    page,
  }) => {
    const gate = await installCanaryNetworkGate(page, [
      CANARY_TOTP,
      CANARY_VAULT_PASSPHRASE,
      'Wrong-Passphrase-Attempt!',
    ]);

    await page.goto('/');
    await page.getByTestId('demo-mode-btn').click();

    // Stage Google account with TOTP
    await page.getByTestId('mfa-option-totp').click();
    await page.getByTestId('totp-secret-input').fill(CANARY_TOTP);
    const expectedNewPassword = (
      await page.getByTestId('generated-password-readout').textContent()
    )?.trim() ?? '';

    await page.getByTestId('save-vault-next-btn').click();
    await page.getByTestId('modal-vault-passphrase').fill(CANARY_VAULT_PASSPHRASE);
    await page.getByTestId('modal-vault-confirm').fill(CANARY_VAULT_PASSPHRASE);
    await page.getByTestId('modal-vault-submit').click();
    await expect(page.getByTestId('vault-passphrase-modal')).toBeHidden({ timeout: 15_000 });

    // Navigate to Vault -> lock it
    await page.getByTestId('nav-vault').click();
    await expect(page.getByTestId('vault-unlocked-view')).toBeVisible();
    await page.getByTestId('vault-lock-btn').click();
    await expect(page.getByTestId('vault-locked-view')).toBeVisible();

    // Wrong passphrase must fail
    await page.getByTestId('vault-passphrase-input').fill('Wrong-Passphrase-Attempt!');
    await page.getByTestId('vault-auth-submit-btn').click();
    await expect(page.getByTestId('vault-error-banner')).toContainText(/Incorrect vault passphrase/i, {
      timeout: 15_000,
    });

    // Correct passphrase unlocks
    await page.getByTestId('vault-passphrase-input').fill(CANARY_VAULT_PASSPHRASE);
    await page.getByTestId('vault-auth-submit-btn').click();
    await expect(page.getByTestId('vault-unlocked-view')).toBeVisible({ timeout: 15_000 });

    // Password is masked by default, then revealed on click
    await expect(page.getByTestId('vault-password-google.com')).toHaveText('••••••••••••••••••••');
    await page.getByTestId('vault-reveal-google.com').click();
    await expect(page.getByTestId('vault-password-google.com')).toHaveText(expectedNewPassword);

    // Live ticking TOTP code is visible in the vault entry
    await expect(page.getByTestId('live-totp-code')).toHaveText(/^\d{3}\s\d{3}$/);

    // Verify 1-tap Bitwarden JSON export download contains TOTP and upgraded password
    const fs = await import('node:fs');
    const [bwDownload] = await Promise.all([
      page.waitForEvent('download'),
      page.getByTestId('export-bitwarden-btn').click(),
    ]);
    expect(bwDownload.suggestedFilename()).toMatch(/bitwarden.*\.json$/);
    const bwPath = await bwDownload.path();
    expect(bwPath).toBeTruthy();
    const bwJson = JSON.parse(fs.readFileSync(bwPath!, 'utf8')) as {
      items: Array<{ login: { password: string; totp: string | null } }>;
    };
    expect(bwJson.items).toHaveLength(1);
    expect(bwJson.items[0].login.password).toBe(expectedNewPassword);
    expect(bwJson.items[0].login.totp).toContain(`secret=${CANARY_TOTP}`);

    // Verify 1Password CSV & Google Password Manager CSV triggers & contents
    const [opDownload] = await Promise.all([
      page.waitForEvent('download'),
      page.getByTestId('export-1password-btn').click(),
    ]);
    expect(opDownload.suggestedFilename()).toMatch(/1password.*\.csv$/);
    const opPath = await opDownload.path();
    const opCsv = fs.readFileSync(opPath!, 'utf8');
    expect(opCsv).toContain('Title,Website,Username,Password,OTPAuth,Notes');
    expect(opCsv).toContain(expectedNewPassword);
    expect(opCsv).toContain(`secret=${CANARY_TOTP}`);

    const [gpmDownload] = await Promise.all([
      page.waitForEvent('download'),
      page.getByTestId('export-google-btn').click(),
    ]);
    expect(gpmDownload.suggestedFilename()).toMatch(/google-passwords.*\.csv$/);
    const gpmPath = await gpmDownload.path();
    const gpmCsv = fs.readFileSync(gpmPath!, 'utf8');
    expect(gpmCsv).toContain('name,url,username,password,note');
    expect(gpmCsv).toContain(expectedNewPassword);

    // Wipe Staging Vault
    await page.getByTestId('vault-wipe-init-btn').click();
    await page.getByTestId('vault-wipe-confirm-btn').click();
    await expect(page.getByTestId('vault-locked-view')).toBeVisible();

    const storedAfterWipe = await page.evaluate(() =>
      window.localStorage.getItem('alfred.staging_vault.v1'),
    );
    expect(storedAfterWipe).toBeNull();

    expect(gate.violations).toEqual([]);
  });

  test('Android Split-Screen compact viewport (412x450) renders cleanly without horizontal overflow', async ({
    page,
  }) => {
    const gate = await installCanaryNetworkGate(page, ['Summer2021!']);
    await page.setViewportSize({ width: 412, height: 450 });
    await page.goto('/');
    await page.getByTestId('demo-mode-btn').click();

    await expect(page.getByTestId('account-upgrade-card')).toBeVisible();
    await page.getByTestId('save-vault-next-btn').scrollIntoViewIfNeeded();
    await expect(page.getByTestId('save-vault-next-btn')).toBeVisible();

    const hasHorizontalOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
    );
    expect(hasHorizontalOverflow).toBe(false);
    expect(gate.violations).toEqual([]);
  });
});

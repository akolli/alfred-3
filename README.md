# Alfred — Personal Security Concierge PWA

A Pixel mobile-first personal security concierge PWA that audits your accounts, ranks them by risk, guides you through upgrading passwords and enabling Pixel Passkeys / 2FA one account at a time in chat, and stages upgraded credentials in an AES-256-GCM encrypted local vault ready to export to Bitwarden, 1Password, or Google Password Manager.

## Privacy Architecture (Hard Boundary)

- **100% On-Device:** CSV parsing (Google Password Manager including `android://` entries, Chrome, Safari, Firefox, Bitwarden), `zxcvbn` password strength scoring, reuse grouping, CSPRNG password/passphrase generation (`crypto.getRandomValues` with rejection sampling), RFC 6238 TOTP code generation (WebCrypto HMAC-SHA1/256/512), and the AES-256-GCM + PBKDF2-SHA256 (310,000 rounds) local Staging Vault all execute strictly in the browser.
- **Zero-Knowledge Concierge:** A typed privacy firewall (`src/security/privacyFirewall.ts`) strips all passwords, usernames, TOTP secrets, notes, and raw URLs before any account metadata reaches the concierge layer.
- **Optional HIBP k-Anonymity Breach Check:** Triggered only by explicit user confirmation. Computes SHA-1 locally and sends **only the 5-character uppercase prefix** to `https://api.pwnedpasswords.com/range/{prefix}` with `Add-Padding: true`.
- **Live Local-Only Privacy Ledger:** Tap the `Local-Only` shield pill in the top bar at any time to inspect every outbound network request made during the session.

## Pixel 11 Pro & Android Split-Screen Workflow

1. Deploy this repository to **Vercel** (zero-config Vite static app; `vercel.json` enforces strict CSP & HSTS headers).
2. Open the HTTPS URL in **Chrome on your Pixel** and tap **⋮ → Add to Home screen / Install app**.
3. Open **Split Screen** on Pixel (Alfred in the top pane, Chrome in the bottom pane) to copy generated passwords, open direct password/2FA links from Alfred's 57-service playbook registry, verify live 6-digit TOTP codes offline, and save to your encrypted local Staging Vault.
4. Open **Vault** to export to **Bitwarden JSON (with TOTP)**, **1Password CSV (with OTPAuth)**, or **Google Password Manager CSV**, then **Wipe Staging Vault**.

## Local Development & Verification

```bash
npm ci
npm run dev       # Local Vite dev server
npm run lint      # ESLint (TypeScript + React Hooks)
npm run build     # TypeScript strict check + production bundle
npm run test      # Vitest unit, RFC 6238 TOTP, AES-GCM vault, and Canary Firewall tests
npm run test:e2e  # Playwright Pixel 7 E2E suite with global network-sniffing canary gate
```

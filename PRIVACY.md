# Privacy Policy — ZeroLatch

Last updated: December 2026

ZeroLatch is a **Zero-Knowledge, Zero-Backend** Chromium browser extension. The developer operates **no backend servers**, collects **no telemetry or analytics**, and never has access to your secrets, passwords, accounts, or browsing history.

## 1. Local-Only Encrypted Storage

- Your OTP secrets, space labels, and entry metadata are encrypted locally inside your browser using **AES-256-GCM** (`EncryptedVaultEnvelope` v2) and stored in `chrome.storage.local` with `TRUSTED_CONTEXTS` access enforcement.
- Your master password is never saved to disk or transmitted anywhere. Encryption keys are derived locally using **Argon2id** (or **WebAuthn PRF + HKDF-SHA256** when you enroll a hardware passkey).

## 2. Ephemeral RAM-Only Session Data

While the vault is unlocked, `chrome.storage.session` (RAM-only, `TRUSTED_CONTEXTS`) temporarily holds:
- The unwrapped Data Encryption Key (**DEK**);
- An ephemeral **HMAC-SHA256** key and short-lived, salted HMAC digests of login identifiers used solely to rank matching accounts on two-step sign-in pages (cleared automatically after 120 seconds or tab close);
- Short-lived OAuth access tokens (if you enable Google Drive sync) and pending unlock tab state.

All session data in `chrome.storage.session` is purged when you lock the vault, when the auto-lock timer expires, when the OS locks (if enabled), or when the browser closes. If you explicitly opt in to **Stay unlocked across browser restarts** in **Settings → Security** (disabled by default), the unwrapped DEK is kept in `chrome.storage.local` (`TRUSTED_CONTEXTS`) until you lock the vault.

## 3. Optional Per-Origin Content Scripts

- ZeroLatch requests **no install-time host permissions** (`<all_urls>` and `host_permissions` are never used).
- On-demand QR scanning and autofill run via `activeTab` + `scripting` only when you invoke ZeroLatch.
- Automatic OTP field detection on a specific website runs only after you explicitly grant optional per-origin permission (`https://<origin>/*`), bulk-approve your vault domains, or opt in to **Auto-detect on all HTTPS sites** — all revocable at any time in **Settings → Security** or Chrome's extension permissions.
- Content scripts never receive raw `secretBase32` keys, vault ciphertext, or entries from other domains, and UI elements render inside a closed `ShadowRoot`.

## 4. Optional Google Drive Sync

Google Drive synchronization is strictly **opt-in**:
- You provide your own Google Cloud **OAuth 2.0 Client ID** and grant the optional `identity` permission.
- ZeroLatch requests only two scopes:
  - `https://www.googleapis.com/auth/drive.appdata` — stores your client-encrypted `zerolatch-vault-v2.enc.json` file inside your personal Google Drive's hidden `appDataFolder` (isolated from your regular Drive files).
  - `https://www.googleapis.com/auth/userinfo.email` — identifies which Google account is linked to a Space and refreshes tokens cleanly.
- All communication goes directly from your browser to Google (`https://accounts.google.com`, `https://oauth2.googleapis.com`, `https://www.googleapis.com`). No ZeroLatch server sits in between.

## 5. Zero Telemetry, Zero External CDNs

- ZeroLatch makes **zero** analytics, crash-reporting, tracking, font, favicon, or CDN network requests.
- The QR code decoder (`zxing_reader.wasm`) is bundled locally inside the extension package (`use_dynamic_url: true`).
- Content Security Policy (`extension_pages`) restricts network connections strictly to `https://www.googleapis.com` and `https://oauth2.googleapis.com`.

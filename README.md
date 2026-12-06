# ZeroLatch

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![SLSA Provenance](https://img.shields.io/badge/Build-Reproducible%20%2B%20SLSA%20v4-0ea5e9)](.github/workflows/release.yml)

[Русская версия (README.ru.md)](README.ru.md) · [Privacy Policy](PRIVACY.md) · [Threat Model](THREAT_MODEL.md)

**ZeroLatch** is an open-source (MIT), Zero-Knowledge, Zero-Backend 2FA authenticator for Chromium browsers (Manifest V3, built with WXT, React 19, and TypeScript) — [`perlyer/zerolatch`](https://github.com/perlyer/zerolatch).

## Key Features

1. **Multi-Source Offline Import & Mac ↔ PC E2EE Sync**
   - Offline batch import from **Google Authenticator** (`otpauth-migration://`) with `batch_id` multi-QR merging and smart deduplication.
   - Direct client-side import from **Aegis** (plain & encrypted `scrypt + AES-256-GCM`), **2FAS** (`.2fas` plain & encrypted `PBKDF2 + AES-256-GCM`), **Ente Auth** (plain & encrypted `Argon2id + XChaCha20-Poly1305`), **Proton Authenticator**, **Bitwarden**, and `otpauth://` lists.
   - Multi-account end-to-end encrypted cross-device sync via each user's private Google Drive `appDataFolder` with deterministic element-wise CRDT merging (`updatedAt` + `deletedAt` tombstones).
2. **In-Page 2FA Enrollment ("Save & Verify in 1 Click")**
   - Detects 2FA setup QR codes directly on the active page (`a[href^="otpauth://"]`, `<canvas>`, `<svg>`, `<img>`, CORS-safe `captureVisibleTab` + `OffscreenCanvas` in RAM, plus manual Base32 text fallback).
   - Auto-populates `Issuer`, `Account`, and `eTLD+1` domain, saves to your chosen space (`AccountSpace`), and inserts the first verification code immediately.
   - Local SVG QR export (`uqr`) inside the popup, blurred by default with a 30-second auto-hide timer for quick transfer to a phone.
3. **Account-Aware Smart Autofill**
   - Correlates first-step login identifiers via an ephemeral `HMAC-SHA256` key in `chrome.storage.session` and login form context analysis.
   - Detects 2FA inputs (`autocomplete="one-time-code"`, segmented 4–8 box grids, open `ShadowRoot`s) while filtering out false positives (`postcode`, `coupon`, `recovery`).
   - Programmatically fills React 18/19, `input-otp`, and segmented OTP inputs + **Smart Next-Window Guard** when `< 2s` remain in the current TOTP window.

## Zero-Backend Architecture

```mermaid
flowchart LR
  WebPage["Web Page (Host DOM)"] <-->|Metadata & 6-8 digits only| ShadowUI["Closed ShadowRoot (mode: closed)"]
  ShadowUI <-->|chrome.runtime.sendMessage (origin & eTLD+1 verified)| SW["Background Service Worker"]
  SW <-->|RAM-only DEK| Session["chrome.storage.session (TRUSTED_CONTEXTS)"]
  SW <-->|AES-256-GCM Envelope v2| Local["chrome.storage.local (TRUSTED_CONTEXTS)"]
  SW <-.->|Optional E2EE blob| Drive["Google Drive appDataFolder"]
```

- **0 developer servers, 0 telemetry, 0 external fonts or favicons.**
- Local QR WASM decoder (`public/wasm/zxing_reader.wasm`) is bundled inside the extension with `use_dynamic_url: true` — zero CDN requests.
- Zero-Scare install permissions (`storage`, `alarms`, `idle`, `activeTab`, `scripting`) — no `<all_urls>` and no install-time `host_permissions`.

## Setting Up Google Drive Sync (Personal Google Cloud OAuth Client ID)

To enable client-side E2EE sync through your Google Drive `appDataFolder`:

1. Open [Google Cloud Console](https://console.cloud.google.com/) and create a project.
2. Enable the **Google Drive API**.
3. Under **OAuth consent screen** (or **Google Auth Platform → Audience / Data Access**):
   - Add scopes `https://www.googleapis.com/auth/drive.appdata` and `https://www.googleapis.com/auth/userinfo.email`.
   - If the app publishing status is **Testing**, add your Google account(s) under **Test users** (otherwise Google will block sign-in with an `Access blocked` error).
4. Under **Clients / Credentials**, create an **OAuth 2.0 Client ID** of type **Web application** (not *Chrome Extension* and not an API key) and add your Redirect URI (`https://<EXTENSION_ID>.chromiumapp.org/oauth2`, shown in ZeroLatch Settings) to **Authorized redirect URIs**.
5. Paste the Client ID (or upload the client JSON) in **Settings → Spaces & Sync** and connect Google accounts to your spaces (`Personal`, `Work`, etc.).

## Local Development & Reproducible Build

Requirements: Node.js `24.13.1` (`.nvmrc`) and `pnpm@12.6.0`.

```bash
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test
SOURCE_DATE_EPOCH=1735689600 pnpm build
node scripts/verify-invariants.mjs
SOURCE_DATE_EPOCH=1735689600 pnpm zip:reproducible
```

Verify GitHub Actions release signature and SLSA provenance:

```bash
gh attestation verify dist-release/zerolatch-chrome-mv3.zip --owner perlyer
sha256sum -c dist-release/SHA256SUMS
```

## License

[MIT](LICENSE) · See [NOTICE](NOTICE) for open-source dependency attributions and the `2fa.directory` domain index.

<p align="center">
  <a href="https://github.com/perlyer/zerolatch">
    <img src="./public/icon/128.png" width="76" height="76" alt="ZeroLatch icon" />
  </a>
</p>

<h1 align="center">ZeroLatch</h1>

<p align="center">Zero-knowledge, zero-backend 2FA authenticator &amp; smart autofill extension for Chrome, Brave, Edge &amp; Arc (Manifest V3).</p>

<p align="center">
  <a href="https://chromewebstore.google.com/detail/zerolatch/njddnfkmajjlbejdhfeoneegocpegppe"><strong>Chrome Web Store</strong></a> ·
  <a href="https://github.com/perlyer/zerolatch/releases/latest">Releases</a> ·
  <a href="https://perlyer.github.io/zerolatch/">Website</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="./PRIVACY.md">Privacy Policy</a> ·
  <a href="./THREAT_MODEL.md">Threat Model</a> ·
  <a href="./SECURITY.md">Security</a> ·
  <a href="./README.ru.md">Русский</a>
</p>

<p align="center">
  <a href="https://chromewebstore.google.com/detail/zerolatch/njddnfkmajjlbejdhfeoneegocpegppe"><img alt="Chrome Web Store" src="https://img.shields.io/badge/Chrome%20Web%20Store-Available-2563eb?style=flat-square&logo=googlechrome&logoColor=white"></a>
  <a href="https://github.com/perlyer/zerolatch/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/perlyer/zerolatch/ci.yml?branch=main&style=flat-square&label=CI&color=2ea44f"></a>
  <a href="https://github.com/perlyer/zerolatch/releases"><img alt="Release" src="https://img.shields.io/github/v/release/perlyer/zerolatch?style=flat-square&label=Release&color=3b82f6"></a>
  <a href="./LICENSE"><img alt="License" src="https://img.shields.io/github/license/perlyer/zerolatch?style=flat-square&label=License&color=64748b"></a>
  <img alt="Manifest V3" src="https://img.shields.io/badge/Chrome-Manifest%20V3-0ea5e9?style=flat-square">
  <a href="https://github.com/perlyer/zerolatch/actions/workflows/release.yml"><img alt="SLSA Provenance" src="https://img.shields.io/badge/Build-Reproducible%20%2B%20SLSA-10b981?style=flat-square"></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./.github/readme/hero-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./.github/readme/hero-light.png" />
    <img src="./.github/readme/hero-dark.png" width="100%" alt="ZeroLatch popup vault, account-aware inline autofill widget, and 1-click QR enrollment toast inside an isolated ShadowRoot" />
  </picture>
</p>

**ZeroLatch** keeps all your TOTP, HOTP, and 5-character Steam secrets encrypted locally on your device with **Argon2id + AES-256-GCM**. There is no ZeroLatch server, no account signup, no analytics, and no persistent install-time access to websites you visit.

---

## Security Scorecard

| Layer | Implementation | Guarantee |
|---|---|---|
| **Vault Encryption** | Argon2id (`@noble/hashes`) + 256-bit DEK (`AES-256-GCM`) | Unique nonce per save; ciphertext stored in `TRUSTED_CONTEXTS` only |
| **Session & Unlock** | Master password or Passkey (`WebAuthn PRF` + `HKDF-SHA256`) | RAM-only by default (`chrome.storage.session`), configurable auto-lock presets incl. "Until browser closes", optional opt-in stay-unlocked across restarts (flagged in Security Audit) |
| **Install Permissions** | `storage`, `alarms`, `idle`, `activeTab`, `scripting` | Zero `<all_urls>`, zero install-time `host_permissions` |
| **DOM & Frame Isolation** | Closed `ShadowRoot`, `e.isTrusted` gate, `frameId === 0` check | Host page JS cannot trigger autofill or inspect Shadow DOM secrets |
| **Supply Chain & QR** | Local `zxing_reader.wasm` (`use_dynamic_url: true`), zero CDNs | Reproducible ZIP + GitHub Attestations SLSA provenance |

## Core Capabilities

- **Zero-Scare Autofill & Smart Next-Window Guard** — Detects single inputs and 4–8 box segmented OTP grids (including React 18/19, `input-otp`, and open ShadowRoots) while rejecting CVVs, ZIP codes, and recovery links. Supports 1-click `+ Auto-detect` in the popup header, 1-click bulk approval for all vault domains, optional opt-in HTTPS-wide auto-detect, and a clickable site-match autofill badge (`Site ↵`). Waits cleanly for the next TOTP window when `< 2s` remain, and validates strict `eTLD+1` domain bounds via `tldts`.
- **Account-Aware Login Correlation** — Correlates first-step usernames using an ephemeral `HMAC-SHA256` key in `chrome.storage.session` so pages with multiple 2FA accounts highlight your exact active login.
- **1-Click QR Enrollment & Encrypted Transfer** — Decodes `otpauth://` / `otpauth-migration://` QR codes locally in WebAssembly on pages you scan, saves to your chosen space, and renders blurred SVG export codes (`uqr`) with a 30-second auto-hide timer.
- **Offline Multi-Format Migration & Backups** — Imports batches from migration QR codes (`batch_id` assembler), encrypted and plain JSON exports (Aegis `scrypt`, 2FAS `PBKDF2`, Ente `Argon2id + XChaCha20-Poly1305`, Proton, Bitwarden), plus full ZeroLatch `.enc.json` vault backup and restore.
- **Separated Spaces & Optional Cloud Sync** — Organize keys into independent spaces (`Personal`, `Work`, etc.) and optionally connect separate Google accounts per space using Google Drive `appDataFolder` with deterministic CRDT tombstones (`updatedAt` / `deletedAt`).

<table>
  <tr>
    <td width="50%">
      <img src="./.github/readme/options-sync.png" width="100%" alt="ZeroLatch Spaces & Sync view with per-space encrypted Google Drive backup and setup steps" />
      <p align="center"><sub><strong>Spaces &amp; E2EE Sync</strong> — isolated profiles + optional per-space Drive backup</sub></p>
    </td>
    <td width="50%">
      <img src="./.github/readme/security-audit.png" width="100%" alt="ZeroLatch Security Audit tab showing RAM-only session state, zero-backend CSP, integrity verify, and live permissions" />
      <p align="center"><sub><strong>Live Security Audit</strong> — RAM session state, AES-GCM integrity check &amp; permission inspector</sub></p>
    </td>
  </tr>
</table>

## Zero-Backend Architecture

```mermaid
flowchart LR
  WebPage["Web Page Host DOM"] <-->|"Metadata & OTP code only"| ShadowUI["Closed ShadowRoot UI"]
  ShadowUI <-->|"Origin & eTLD+1 verified IPC"| SW["Background Service Worker"]
  SW <-->|"RAM-only DEK"| Session["chrome.storage.session (TRUSTED_CONTEXTS)"]
  SW <-->|"AES-256-GCM Envelope v2"| Local["chrome.storage.local (TRUSTED_CONTEXTS)"]
  SW -.->|"Optional E2EE blob"| Drive["Google Drive appDataFolder"]
```

- **0 developer servers, 0 telemetry, 0 remote fonts, 0 third-party CDNs.**
- All `wasm` and `@fontsource-variable/montserrat` assets are bundled locally inside the extension package (`2.88 MB`).

---

## Install

### Option A — Chrome Web Store (Recommended)
Install directly from the **[ZeroLatch Chrome Web Store listing](https://chromewebstore.google.com/detail/zerolatch/njddnfkmajjlbejdhfeoneegocpegppe)** in Chrome, Brave, Edge, or Arc.

### Option B — GitHub Releases (Reproducible ZIP)
1. Download `zerolatch-chrome-mv3.zip` from [Releases](https://github.com/perlyer/zerolatch/releases) and extract it to a folder.
2. Open `chrome://extensions` in Chrome, Brave, Edge, or Arc.
3. Enable **Developer mode** (top right), click **Load unpacked**, and select the extracted folder.

<details>
<summary><strong>Optional: Google Drive Sync Setup (Personal Google Cloud OAuth Client ID)</strong></summary>

ZeroLatch ships without a central OAuth backend so synced encrypted vaults stay under your own Google Cloud project:

1. Open [Google Cloud Console](https://console.cloud.google.com/) and create or select a project.
2. Enable the **Google Drive API**.
3. Under **OAuth consent screen** (or **Google Auth Platform → Audience / Data Access**):
   - Add scopes `https://www.googleapis.com/auth/drive.appdata` and `https://www.googleapis.com/auth/userinfo.email`.
   - While in **Testing** status, add your Google account(s) under **Test users** so Google does not return `Access blocked`.
4. Under **Clients / Credentials**, create an **OAuth 2.0 Client ID** of type **Web application** (*not* Chrome Extension and *not* API key), and add your Redirect URI (`https://<EXTENSION_ID>.chromiumapp.org/oauth2`, shown inside ZeroLatch **Settings → Spaces & Sync**) to **Authorized redirect URIs**.
5. Paste the Client ID (or upload the client JSON) in **Settings → Spaces & Sync** and click **Connect Drive**.

</details>

## FAQ

- **Which 2FA apps can I migrate from?**  
  ZeroLatch imports Google Authenticator migration QR batches (`otpauth-migration://`) as well as plain and encrypted JSON backups from Aegis (`scrypt`), 2FAS (`PBKDF2`), Ente Auth (`Argon2id + XChaCha20-Poly1305`), Proton Authenticator, and Bitwarden.
- **Does it support 5-character Steam Guard codes and HOTP?**  
  Yes — ZeroLatch supports standard 6–8 digit TOTP, counter-based HOTP, and 5-character Steam Guard tokens.
- **Where can I install ZeroLatch?**  
  You can install directly from the [Chrome Web Store](https://chromewebstore.google.com/detail/zerolatch/njddnfkmajjlbejdhfeoneegocpegppe), download the verifiable build archive from [GitHub Releases](https://github.com/perlyer/zerolatch/releases/latest), or build locally from source.
- **Why are there zero install-time `host_permissions`?**  
  ZeroLatch uses `activeTab` and explicit permissions so it never reads websites in the background by default. You can enable auto-detect in 1 click per site (`+ Auto-detect` in the popup header), bulk-approve all vault domains from Settings, or opt in to all-HTTPS auto-detect.

## Build From Source & Verify Provenance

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

[MIT](LICENSE) · See [NOTICE](NOTICE) for open-source dependency attributions and the embedded domain index.

# Security Policy

## Architectural Security Invariants

ZeroLatch enforces the following verifiable invariants in source code and CI (`scripts/verify-invariants.mjs`):

1. **Zero-Backend & Zero Telemetry**: Zero developer-controlled servers, analytics, remote fonts, or external favicon lookups.
2. **No Plaintext Secrets on Disk**: `chrome.storage.local` stores only `EncryptedVaultEnvelope` v2 (`AES-256-GCM`, 128-bit auth tag, fresh 96-bit CSPRNG nonce on every save). Storage access level is locked to `TRUSTED_CONTEXTS`.
3. **RAM-Only Key Lifecycle (Default)**: By default, the decrypted Data Encryption Key (`DEK`) resides strictly in `chrome.storage.session` and is wiped on auto-lock (`chrome.alarms`, default 60 min with configurable presets including "Until browser closes"), optional OS screen lock (`chrome.idle`, off by default), or manual lock. If the user explicitly opts in to **Stay unlocked across browser restarts** (off by default), the unwrapped `DEK` is persisted in `chrome.storage.local` (`TRUSTED_CONTEXTS`) until manual lock and is clearly flagged in the Security Audit tab.
4. **Domain-Scoped One-Way Dispensing**: Content scripts never receive `secretBase32` or the vault index. The Background Service Worker verifies `sender.tab.url` (`origin` + `eTLD+1` via `tldts`), blocks cross-origin iframes, and dispenses only 5–8 digit OTP codes.
5. **Closed ShadowRoot Isolation**: Inline autofill and QR enrollment UI mount inside `attachShadow({ mode: 'closed' })` with event isolation. The master password is never entered inside host web page DOM.
6. **Strict CSP**: `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; style-src 'self' 'unsafe-inline'; connect-src https://www.googleapis.com https://oauth2.googleapis.com`.
7. **Zero-Scare Permissions**: Base install requests only `["storage", "alarms", "idle", "activeTab", "scripting"]`. Host permissions (`https://*/*`) and `identity` are strictly optional and user-initiated.

## Cryptographic Specification

- **KDF**: Argon2id (`@noble/hashes`) executed inside a dedicated Web Worker (`owasp-min`: `m=19456, t=2, p=1`; `balanced`: `m=32768, t=3, p=1`; `standard`: `m=65536, t=3, p=1`) with 16-byte CSPRNG salt.
- **Key Wrapping (Envelope v2)**: 256-bit DEK wrapped with KEK via `AES-256-GCM` (96-bit nonce). Optional WebAuthn PRF slots derive KEK using `HKDF-SHA256` (`info = "zerolatch-dek-wrap-v2"`), while enforcing retention of at least one `argon2id-password` slot.
- **OTP Engine**: RFC 6238 TOTP & RFC 4226 HOTP via Web Crypto `HMAC` (`SHA-1`, `SHA-256`, `SHA-512`) using 64-bit big-endian counters (`DataView.setBigUint64`).

## Reporting a Vulnerability

If you discover a security vulnerability, please open a private security advisory in the repository or contact the maintainers before public disclosure.

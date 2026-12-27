# Threat Model — ZeroLatch

| Threat | Mitigation in ZeroLatch |
|---|---|
| **Malicious page JS reading OTP UI or stealing vault secrets** | Content scripts never receive `secretBase32`, vault ciphertext, or other domains' entries. Inline UI mounts in a `mode: 'closed'` `ShadowRoot` with event isolation. Master password is never accepted in web page DOM. |
| **Cross-origin `<iframe>` requesting OTP codes** | `validateContentSender()` in `src/core/messaging/senderTrust.ts` rejects any message where `sender.frameId !== 0`, `sender.url` origin differs from `sender.tab.url` origin, or `sender.origin` is mismatched/`'null'`. |
| **Phishing lookalike domains (`github.com.evil.org`, `mygithub.com`)** | `domainMatcher.ts` parses `eTLD+1` via `tldts` and requires exact `eTLD+1` equality on `https:` origins (plus `localhost`/`127.0.0.1` for local SSO testing). |
| **Disk / profile forensics reading `chrome.storage.local`** | Only `EncryptedVaultEnvelope` v2 (`AES-256-GCM`) is persisted by default. `DEK` and ephemeral login correlation HMAC key live solely in RAM (`chrome.storage.session`) and are purged on auto-lock / OS lock (unless the user explicitly opts in to *Stay unlocked across browser restarts*, which persists the DEK in `TRUSTED_CONTEXTS` until manual lock). |
| **Nonce reuse across edits or multi-device sync** | `encryptVaultPayload()` generates a fresh 96-bit CSPRNG `payloadNonceHex` on every single save and sync upload. |
| **Google Drive account compromise** | Only the client-encrypted `zerolatch-vault-v2.enc.json` blob is uploaded to `appDataFolder`. Without the master password (or hardware PRF key), the Drive blob reveals zero secrets or issuer names. |
| **Concurrent edits on Mac & Windows overwriting keys** | `vaultMerger.ts` performs deterministic element-wise merging by `id`, `updatedAt`, `deletedAt` tombstones, and normalized `(secretBase32, accountName)` reconciliation. |
| **Clipboard snooping after manual copy** | Best-effort clipboard auto-clear after the configured timeout (default 30 seconds) **while the extension popup stays open**, overwriting the clipboard *only* if `navigator.clipboard.readText()` still matches the copied OTP code. |
| **Supply-chain / CDN tampering** | `zxing_reader.wasm` is bundled locally (`public/wasm/`), all CDN fallback URLs are stripped at build time (`scripts/verify-invariants.mjs`), and releases are reproducible + SLSA attested. |

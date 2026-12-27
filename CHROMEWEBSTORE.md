# Chrome Web Store Listing — ZeroLatch

> Last Updated: 2026-12-27
> Extension ID: `njddnfkmajjlbejdhfeoneegocpegppe`
> Listing URL: https://chromewebstore.google.com/detail/zerolatch/njddnfkmajjlbejdhfeoneegocpegppe

## Store Listing

**Extension Name** [REQUIRED]
ZeroLatch

**Short Description** [REQUIRED]
Zero-knowledge, zero-backend 2FA authenticator with instant QR capture, smart account-aware autofill, and E2EE Google Drive sync.

**Detailed Description** [REQUIRED]
ZeroLatch is a private, offline-first two-factor authentication (2FA) vault and smart autofill extension that keeps your codes encrypted on your own device with no developer servers, no account signup, and no tracking.

Key features:
Encrypted local vault supporting 6-8 digit TOTP, counter-based HOTP, and 5-character Steam Guard codes.
Smart one-click autofill for both single inputs and 4-8 box code grids, with automatic waiting for the next code window when less than 2 seconds remain.
Account-aware matching highlights the right 2FA code automatically when you have multiple accounts on the same website.
Instant QR code scanning and blurred export QR codes that hide automatically after 30 seconds.
Flexible opt-in auto-detect: enable auto-detect in one click for the current site, bulk-approve all domains already in your vault, or optionally turn on auto-detect across all HTTPS sites.
Convenient unlocking with a master password or hardware passkey, configurable auto-lock presets including "Until browser closes", optional stay-unlocked mode across browser restarts (clearly flagged in the Security Audit view), and automatic return to your original tab after unlocking.
Privacy blur on the code list so codes reveal only when hovered, plus one-click site-match autofill badges.
Isolated spaces (Personal, Work, and custom profiles) with optional end-to-end encrypted Google Drive backup using your own Google Cloud OAuth Client ID.
Offline import and migration from Google Authenticator QR batches, Aegis, 2FAS, Ente Auth, Proton Authenticator, and Bitwarden (plain and encrypted JSON), plus encrypted vault backup and restore.
Localized interface in English, Russian, German, Spanish, and Chinese with dark and light themes.

How to use:
1. Create a master password to initialize your encrypted vault.
2. Add keys manually, scan a setup QR code directly on any website, or import an existing authenticator backup.
3. Click the matching site badge or use the inline prompt to autofill codes safely.
4. Open Settings to configure auto-lock, manage approved sites, organize spaces, or inspect live security status and permissions.

Privacy and permissions:
ZeroLatch requests zero website access at install time. On-demand scanning and autofill run only when you invoke the extension, and automatic code field detection runs only on sites you explicitly approve. Your secrets never leave your device unless you opt in to encrypted Google Drive sync directly with your own Google account.

Support and source code:
https://github.com/perlyer/zerolatch

**Category** [REQUIRED]
Productivity

**Single Purpose** [REQUIRED]
Stores encrypted two-factor authentication codes locally in the browser and autofills or displays them on matching websites when requested by the user.

**Primary Language** [REQUIRED]
English (localized in English, Russian, German, Spanish, and Chinese)

## Graphics & Assets

| Asset | Dimensions | Status | Filename |
|-------|-----------|--------|----------|
| Store Icon [REQUIRED] | 128×128 PNG | ✅ Ready | `dist-release/cws-assets/store-icon-128.png` |
| Screenshot 1 [REQUIRED] | 1280×800 | ✅ Ready | `dist-release/cws-assets/screenshot-1-popup.jpg` |
| Screenshot 2 [RECOMMENDED] | 1280×800 | ✅ Ready | `dist-release/cws-assets/screenshot-2-options.jpg` |
| Screenshot 3 [RECOMMENDED] | 1280×800 | ✅ Ready | `dist-release/cws-assets/screenshot-3-audit.jpg` |
| Small Promo Tile [RECOMMENDED] | 440×280 | ✅ Ready | `dist-release/cws-assets/promo-small-440x280.jpg` |
| Marquee Promo Tile | 1400×560 | ⬜ Not created | — |

### Screenshot Notes
- `screenshot-1-popup.jpg`: Vault popup with TOTP/HOTP/Steam codes and matching site autofill UI.
- `screenshot-2-options.jpg`: Settings view showing Spaces & Sync configuration and Google Drive setup steps.
- `screenshot-3-audit.jpg`: Security Audit view displaying vault integrity checks, session state, and active permissions.
- Consider refreshing screenshots in a future pass to showcase the new v0.1.2 `+ Auto-detect` header button, `Site ↵` badge, and Privacy Blur hover controls.

## Permissions Justification

| Permission | Type | Justification |
|------------|------|---------------|
| `storage` | permissions | Stores the user's encrypted 2FA vault, preferences, approved site list, and temporary unlocked session key locally inside the browser. |
| `alarms` | permissions | Schedules the user-configured auto-lock timer to clear the unlocked session key after inactivity. |
| `idle` | permissions | Detects when the operating system locks or becomes idle so ZeroLatch can optionally lock the vault automatically. |
| `activeTab` | permissions | Grants temporary access to the active tab only when the user clicks the extension or presses the shortcut to scan a 2FA QR code or autofill a code. |
| `scripting` | permissions | Injects the on-demand QR scanner or autofill helper into the active tab when invoked by the user, and registers automatic detection only on origins the user explicitly approves. |
| `identity` | optional_permissions | Requested only if the user opts in to end-to-end encrypted Google Drive backup, allowing OAuth sign-in directly to the user's own Google account. |
| `https://*/*` | optional_host_permissions | Requested only per origin or when the user explicitly opts in to "Auto-detect on all HTTPS sites" in Settings so ZeroLatch can detect 2FA input fields automatically without install-time host access. |

## Privacy & Data Use

### Data Collection

**Does the extension collect user data?** No (zero data is collected by or transmitted to the developer).

| Data Type | Collected? | Transmitted Off-Device? | Purpose | Shared with Third Parties? |
|-----------|-----------|------------------------|---------|---------------------------|
| Personally identifiable info | No | Only if user opts into Google Drive sync (`userinfo.email` stays between browser and Google) | Identify linked Google account for optional Drive sync | No |
| Health info | No | No | — | No |
| Financial info | No | No | — | No |
| Authentication info | Stored locally only (encrypted) | Optional E2EE encrypted blob to user's own Google Drive `appDataFolder` only when enabled | Core 2FA vault & user-initiated backup | No |
| Personal communications | No | No | — | No |
| Location | No | No | — | No |
| Web history | No | No | — | No |
| User activity | No | No | — | No |
| Website content | No (ephemeral local DOM detection only on user action / approved sites) | No | Detect OTP inputs and QR setup codes locally | No |

### Data Use Certification
- [x] Data is NOT sold to third parties
- [x] Data is NOT used for purposes unrelated to the extension's core functionality
- [x] Data is NOT used for creditworthiness or lending purposes

## Privacy Policy

**Privacy Policy URL** [REQUIRED]
https://github.com/perlyer/zerolatch/blob/main/PRIVACY.md

## Distribution

**Visibility**: Public
**Regions**: All regions

## Developer Info

**Publisher Name** [REQUIRED]
perlyer

**Contact Email** [REQUIRED]
Verify and maintain in the Chrome Developer Dashboard (publicly displayed on the listing).

**Support URL / Email** [RECOMMENDED]
https://github.com/perlyer/zerolatch/issues

**Homepage URL** [RECOMMENDED]
https://perlyer.github.io/zerolatch/

## Version History

| Version | Date | Changes | Status |
|---------|------|---------|--------|
| 0.1.2 | 2026-12-27 | Added 1-click `+ Auto-detect` in popup header, bulk vault-domain approval, opt-in HTTPS-wide auto-detect, flexible auto-lock presets incl. "Until browser closes", optional stay-unlocked across restarts (flagged in Security Audit), auto-close/refocus after unlock, clickable `Site ↵` autofill badge, Privacy Blur hover fix, amber autofill fallback notice, dead-code cleanup, and updated docs. | Ready to submit |
| 0.1.1 | 2026-12-13 | Cleared TOTP/KDF caches on lock, background runtime caching and chunk splitting, live Chrome Web Store links. | Published |
| 0.1.0 | 2026-12-07 | Initial Manifest V3 release with encrypted local vault, passkey unlock, offline QR enrollment, smart autofill, multi-format import, Spaces, and optional Google Drive sync. | Published |

## Review Notes

### Known Issues / Limitations
- Zero-Scare Install: ZeroLatch intentionally omits install-time `host_permissions` and static `content_scripts`. Reviewers testing automatic OTP field detection should either click `+ Auto-detect` in the popup header for a site, bulk-approve vault sites, or toggle "Auto-detect on all HTTPS sites" in Settings → Approved Sites.
- Stay unlocked across browser restarts is **disabled by default** and clearly displays an amber warning in Settings and in the Security Audit tab when enabled.
- Optional Google Drive sync requires the user to supply their own Google Cloud OAuth 2.0 Client ID (Web application).
- All code and QR decoding assets are bundled locally; zero remote code or CDN fetches are used.
- Package archive: `dist-release/zerolatch-chrome-mv3.zip` (built reproducibly via `pnpm zip:reproducible`, verified by `scripts/verify-invariants.mjs`).

### Rejection History
None.

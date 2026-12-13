import { BRAND } from '../src/config/brand';
import {
  doesEntryMatchPage,
  extractEtldPlusOne,
  extractOrigin,
  normalizeDomainEntry,
  suggestDomainsForIssuer,
} from '../src/core/autofill/domainMatcher';
import { isValidBase32, normalizeBase32 } from '../src/core/crypto/base32';
import { bytesToHex, hexToBytes, toArrayBuffer, utf8ToBytes } from '../src/core/crypto/bytes';
import {
  addWebAuthnPrfSlot,
  createVaultEnvelope,
  decryptVaultPayload,
  encryptVaultPayload,
  removeKeySlot,
  replacePasswordSlot,
  unlockEnvelopeWithPassword,
  unlockEnvelopeWithPrf,
  verifyEnvelopeIntegrity,
} from '../src/core/crypto/envelope';
import { KDF_PROFILES, terminateKdfWorker } from '../src/core/crypto/kdf';
import type {
  CapturedQrPreviewResponse,
  ContentToBgMessage,
  DomainCandidatesResponse,
  EnrollQrEntryResponse,
  ExtensionToBgMessage,
  RequestedOtpCodeResponse,
  VaultSnapshotResponse,
  VaultStatusResponse,
} from '../src/core/messaging/protocol';
import {
  isTrustedExtensionSender,
  validateContentSender,
} from '../src/core/messaging/senderTrust';
import { applyDeduplicatedImport, previewDeduplication } from '../src/core/otp/deduplicator';
import { clearTotpKeyCache, generateHotp, generateTotpWithGuard } from '../src/core/otp/totp';
import { parseOtpAuthUri } from '../src/core/otp/uri';
import { decodeQrFromDataUrlRegion } from '../src/core/qr/scanner';
import {
  clearSessionPendingUnlock,
  clearSessionVault,
  enforceTrustedStorageAccess,
  getOrCreateSessionHmacKey,
  getSessionDek,
  getSessionGoogleTokens,
  getSessionLastActive,
  getSessionLoginHints,
  getSessionPendingUnlock,
  loadEncryptedVault,
  loadSettings,
  loadSyncStatus,
  removeSessionGoogleToken,
  saveEncryptedVault,
  saveSettings,
  saveSyncStatus,
  setSessionDek,
  setSessionGoogleToken,
  setSessionLoginHints,
  setSessionPendingUnlock,
  touchSessionActivity,
} from '../src/core/storage/vaultStore';
import {
  GOOGLE_AUTH_EXPIRED,
  REMOTE_VAULT_PASSPHRASE_REQUIRED,
  connectGoogleAccount,
  syncWithGoogleDriveAppData,
  trySilentGoogleToken,
} from '../src/core/sync/googleDriveAppData';
import { mergeVaults } from '../src/core/sync/vaultMerger';
import type {
  AccountSpace,
  AutofillCandidate,
  EncryptedVaultEnvelope,
  GoogleAccountTokenRecord,
  KeySlot,
  LanguagePreference,
  OtpAlgorithm,
  OtpEntry,
  OtpKind,
  SupportedLocale,
  VaultPayload,
  ZeroLatchSettings,
} from '../src/core/types';

const DYNAMIC_SCRIPT_ID = `${BRAND.slug}_approved_origins_autofill`;
const UNLOCKED_VAULT_CACHE_TTL_MS = 10_000;
const VALID_DIGITS = new Set<OtpEntry['digits']>([5, 6, 7, 8]);
const VALID_ALGORITHMS = new Set<OtpAlgorithm>(['SHA1', 'SHA256', 'SHA512']);
const VALID_KINDS = new Set<OtpKind>(['totp', 'hotp', 'steam']);

const DEFAULT_SPACE_LABELS: Record<SupportedLocale, { personal: string; work: string }> = {
  ru: { personal: 'Личный', work: 'Рабочий' },
  en: { personal: 'Personal', work: 'Work' },
  de: { personal: 'Persönlich', work: 'Arbeit' },
  es: { personal: 'Personal', work: 'Trabajo' },
  zh: { personal: '个人', work: '工作' },
};

function getDefaultSpaceLabels(pref: LanguagePreference): { personal: string; work: string } {
  let locale: SupportedLocale = 'en';
  if (pref !== 'auto' && pref in DEFAULT_SPACE_LABELS) {
    locale = pref;
  } else if (typeof navigator !== 'undefined' && navigator.language) {
    const lang = navigator.language.toLowerCase();
    if (lang.startsWith('ru')) locale = 'ru';
    else if (lang.startsWith('de')) locale = 'de';
    else if (lang.startsWith('es')) locale = 'es';
    else if (lang.startsWith('zh')) locale = 'zh';
  }
  return DEFAULT_SPACE_LABELS[locale];
}

interface UnlockedVaultCacheEntry {
  dekHex: string;
  updatedAt: number;
  payloadNonceHex: string;
  slotsUpdatedAt?: number;
  cachedAt: number;
  dek: Uint8Array<ArrayBuffer>;
  envelope: EncryptedVaultEnvelope;
  payload: VaultPayload;
}

let unlockedVaultCache: UnlockedVaultCacheEntry | null = null;
let cachedHmacKey: { keyHex: string; cryptoKey: CryptoKey } | null = null;
let syncInProgress = false;
let vaultLockChain: Promise<void> = Promise.resolve();
let settingsLockChain: Promise<void> = Promise.resolve();
let scriptRegistrationChain: Promise<void> = Promise.resolve();

function clearUnlockedVaultCache(): void {
  if (unlockedVaultCache) {
    unlockedVaultCache.dek.fill(0);
    unlockedVaultCache = null;
  }
}

function setUnlockedVaultCache(
  dek: Uint8Array,
  envelope: EncryptedVaultEnvelope,
  payload: VaultPayload,
  dekHex = bytesToHex(dek),
): void {
  clearUnlockedVaultCache();
  const dekCopy = new Uint8Array(new ArrayBuffer(dek.byteLength));
  dekCopy.set(dek);
  unlockedVaultCache = {
    dekHex,
    updatedAt: envelope.updatedAt,
    payloadNonceHex: envelope.payloadNonceHex,
    slotsUpdatedAt: envelope.slotsUpdatedAt,
    cachedAt: Date.now(),
    dek: dekCopy,
    envelope,
    payload,
  };
}

function copyDek(dek: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(dek.byteLength));
  copy.set(dek);
  return copy;
}

function withVaultLock<T>(fn: () => Promise<T>): Promise<T> {
  const run = vaultLockChain.then(fn, fn);
  vaultLockChain = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

function withSettingsLock<T>(fn: () => Promise<T>): Promise<T> {
  const run = settingsLockChain.then(fn, fn);
  settingsLockChain = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

function sanitizeDigits(raw: unknown): OtpEntry['digits'] {
  return typeof raw === 'number' && VALID_DIGITS.has(raw as OtpEntry['digits'])
    ? (raw as OtpEntry['digits'])
    : 6;
}

function sanitizeAlgorithm(raw: unknown): OtpAlgorithm {
  return typeof raw === 'string' && VALID_ALGORITHMS.has(raw as OtpAlgorithm)
    ? (raw as OtpAlgorithm)
    : 'SHA1';
}

function sanitizeKind(raw: unknown): OtpKind {
  return typeof raw === 'string' && VALID_KINDS.has(raw as OtpKind) ? (raw as OtpKind) : 'totp';
}

function sanitizePeriod(raw: unknown): number {
  return typeof raw === 'number' && Number.isFinite(raw) && raw > 0 ? Math.round(raw) : 30;
}

function sanitizeCounter(raw: unknown): number {
  return typeof raw === 'number' && Number.isInteger(raw) && raw >= 0 ? raw : 0;
}

function sanitizeStringArray(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter((v): v is string => typeof v === 'string');
}

function sanitizeSettings(settings: ZeroLatchSettings): ZeroLatchSettings {
  const { keepassxcKeyPair: _kp, keepassxcDatabaseHash: _hash, ...rest } = settings;
  return { ...rest, keepassxcEnabled: false };
}

function matchesSyncMarker(err: unknown, marker: unknown): boolean {
  if (typeof marker === 'function' && err instanceof marker) return true;
  if (typeof marker === 'string' && err instanceof Error) {
    const code = (err as { code?: unknown }).code;
    return code === marker || err.name === marker || err.message.includes(marker);
  }
  return false;
}

async function resumePendingUnlockTab(): Promise<void> {
  const pending = await getSessionPendingUnlock();
  if (!pending) return;
  await clearSessionPendingUnlock();

  if (typeof pending.windowId === 'number') {
    await chrome.windows.remove(pending.windowId).catch(() => undefined);
  }
  await injectAndScanTab(pending.tabId, 'manual').catch(() => undefined);
}

async function getSessionHmacCryptoKey(): Promise<CryptoKey> {
  const rawKey = await getOrCreateSessionHmacKey();
  const keyHex = bytesToHex(rawKey);
  if (cachedHmacKey && cachedHmacKey.keyHex === keyHex) {
    return cachedHmacKey.cryptoKey;
  }
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(rawKey),
    { name: 'HMAC', hash: { name: 'SHA-256' } },
    false,
    ['sign'],
  );
  cachedHmacKey = { keyHex, cryptoKey };
  return cryptoKey;
}

async function computeIdentifierMac(identifier: string, preloadedKey?: CryptoKey): Promise<string> {
  const normalized = identifier.trim().toLowerCase();
  const key = preloadedKey ?? (await getSessionHmacCryptoKey());
  const sig = await globalThis.crypto.subtle.sign(
    'HMAC',
    key,
    toArrayBuffer(utf8ToBytes(normalized)),
  );
  return bytesToHex(new Uint8Array(sig));
}

async function isSessionIdleExpired(settings?: ZeroLatchSettings): Promise<boolean> {
  const cfg = settings ?? (await loadSettings());
  if (cfg.autoLockMinutes <= 0) return false;
  const lastActive = await getSessionLastActive();
  if (lastActive === null) return false;
  return Date.now() - lastActive >= cfg.autoLockMinutes * 60_000;
}

async function getUnlockedVault(touchActivity = true): Promise<{
  dek: Uint8Array<ArrayBuffer>;
  envelope: NonNullable<Awaited<ReturnType<typeof loadEncryptedVault>>>;
  payload: VaultPayload;
} | null> {
  const dek = await getSessionDek();
  if (!dek || dek.byteLength !== 32) {
    clearUnlockedVaultCache();
    if (dek) {
      await lockVault();
    }
    return null;
  }
  if (await isSessionIdleExpired()) {
    await lockVault();
    return null;
  }
  const envelope = await loadEncryptedVault();
  if (!envelope) {
    clearUnlockedVaultCache();
    return null;
  }

  const dekHex = bytesToHex(dek);
  const now = Date.now();
  if (
    unlockedVaultCache &&
    now - unlockedVaultCache.cachedAt < UNLOCKED_VAULT_CACHE_TTL_MS &&
    unlockedVaultCache.dekHex === dekHex &&
    unlockedVaultCache.updatedAt === envelope.updatedAt &&
    unlockedVaultCache.payloadNonceHex === envelope.payloadNonceHex &&
    unlockedVaultCache.slotsUpdatedAt === envelope.slotsUpdatedAt
  ) {
    if (touchActivity) {
      await touchSessionActivity();
    }
    return {
      dek: copyDek(unlockedVaultCache.dek),
      envelope: unlockedVaultCache.envelope,
      payload: unlockedVaultCache.payload,
    };
  }

  try {
    const payload = await decryptVaultPayload(dek, envelope);
    setUnlockedVaultCache(dek, envelope, payload, dekHex);
    if (touchActivity) {
      await touchSessionActivity();
    }
    return { dek, envelope, payload };
  } catch {
    await lockVault();
    return null;
  }
}

async function persistUpdatedPayload(
  dek: Uint8Array,
  slots: NonNullable<Awaited<ReturnType<typeof loadEncryptedVault>>>['slots'],
  payload: VaultPayload,
  slotsUpdatedAt?: number,
): Promise<void> {
  clearUnlockedVaultCache();
  const updatedEnvelope = await encryptVaultPayload(dek, payload, slots);
  const envelopeToSave: EncryptedVaultEnvelope =
    slotsUpdatedAt !== undefined ? { ...updatedEnvelope, slotsUpdatedAt } : updatedEnvelope;
  await saveEncryptedVault(envelopeToSave);
}

async function scheduleAutoLockAlarm(): Promise<void> {
  const settings = await loadSettings();
  await chrome.alarms.clear(BRAND.autolockAlarmName);
  if (settings.autoLockMinutes > 0) {
    chrome.alarms.create(BRAND.autolockAlarmName, {
      delayInMinutes: settings.autoLockMinutes,
    });
  }
}

async function ensureSyncAlarm(): Promise<void> {
  const existing = await chrome.alarms.get(BRAND.syncAlarmName);
  if (!existing) {
    chrome.alarms.create(BRAND.syncAlarmName, {
      periodInMinutes: BRAND.autoSyncIntervalMinutes,
    });
  }
}

async function lockVault(): Promise<void> {
  clearUnlockedVaultCache();
  clearTotpKeyCache();
  terminateKdfWorker();
  cachedHmacKey = null;
  await clearSessionVault();
  await chrome.alarms.clear(BRAND.autolockAlarmName);
}

function originToMatchPattern(origin: string): string {
  const normalized = origin.endsWith('/') ? origin.slice(0, -1) : origin;
  return `${normalized}/*`;
}

async function doSyncRegisteredContentScripts(settings?: ZeroLatchSettings): Promise<void> {
  const cfg = settings ?? (await loadSettings());
  try {
    await chrome.scripting.unregisterContentScripts({ ids: [DYNAMIC_SCRIPT_ID] });
  } catch {
    // Not registered yet
  }

  const approvedMatches: string[] = [];
  for (const origin of cfg.approvedOrigins) {
    try {
      const pattern = originToMatchPattern(origin);
      const granted = await chrome.permissions.contains({ origins: [pattern] });
      if (granted) {
        approvedMatches.push(pattern);
      }
    } catch {
      // Skip malformed origin
    }
  }

  if (approvedMatches.length === 0) return;

  try {
    await chrome.scripting.registerContentScripts([
      {
        id: DYNAMIC_SCRIPT_ID,
        matches: approvedMatches,
        js: ['content-scripts/autofill.js'],
        runAt: 'document_idle',
        allFrames: false,
      },
    ]);
  } catch {
    // Ignore registration error during unit test mocks
  }
}

function syncRegisteredContentScripts(settings?: ZeroLatchSettings): Promise<void> {
  const run = scriptRegistrationChain.then(
    () => doSyncRegisteredContentScripts(settings),
    () => doSyncRegisteredContentScripts(settings),
  );
  scriptRegistrationChain = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

function registerOriginScript(origin: string): Promise<ZeroLatchSettings> {
  return withSettingsLock(async () => {
    const settings = await loadSettings();
    const updated = await saveSettings({
      approvedOrigins: [...settings.approvedOrigins, origin],
    });
    await syncRegisteredContentScripts(updated);
    return updated;
  });
}

async function injectAndScanTab(tabId: number, mode: 'auto' | 'manual'): Promise<void> {
  try {
    await chrome.tabs.sendMessage(tabId, { type: 'ZEROLATCH_SCAN_NOW', mode });
    return;
  } catch {
    // Content script not yet injected on this tab -> inject via activeTab / scripting
  }

  await chrome.scripting.executeScript({
    target: { tabId, allFrames: false },
    files: ['content-scripts/autofill.js'],
  });

  // Give script one tick to register listener
  await new Promise((r) => setTimeout(r, 80));
  await chrome.tabs.sendMessage(tabId, { type: 'ZEROLATCH_SCAN_NOW', mode }).catch(() => undefined);
}

function enrichAllowedDomains(entryDomains: string[], issuer: string, extraOriginUrl?: string): string[] {
  const set = new Set<string>();
  for (const d of entryDomains) {
    const norm = normalizeDomainEntry(d);
    if (norm) set.add(norm);
  }
  for (const suggested of suggestDomainsForIssuer(issuer)) {
    set.add(suggested);
  }
  if (extraOriginUrl) {
    const etld = extractEtldPlusOne(extraOriginUrl);
    if (etld) set.add(etld);
  }
  return Array.from(set);
}

async function syncSingleSpaceWithRetry(params: {
  space: AccountSpace;
  localVault: VaultPayload;
  slots: KeySlot[];
  dek: Uint8Array;
  slotsUpdatedAt?: number;
  clientId: string;
  tokens: Record<string, GoogleAccountTokenRecord>;
  interactiveOnMissingToken: boolean;
  remotePassword?: string;
}) {
  const email = params.space.syncProvider!.accountEmailHint.toLowerCase();
  let tokenRecord = params.tokens[email];
  if (!tokenRecord || tokenRecord.expiresAt <= Date.now()) {
    let silent: GoogleAccountTokenRecord | null = null;
    try {
      silent = await trySilentGoogleToken(params.clientId, email);
    } catch {
      silent = null;
    }
    if (silent) {
      tokenRecord = silent;
      params.tokens[email] = silent;
      await setSessionGoogleToken(silent);
    } else if (params.interactiveOnMissingToken) {
      tokenRecord = await connectGoogleAccount(params.clientId, email);
      params.tokens[email] = tokenRecord;
      await setSessionGoogleToken(tokenRecord);
    } else {
      throw new Error('Re-authentication required');
    }
  }

  try {
    return await syncWithGoogleDriveAppData({
      space: params.space,
      localVault: params.localVault,
      slots: params.slots,
      dek: params.dek,
      accessToken: tokenRecord.accessToken,
      remotePassword: params.remotePassword,
      slotsUpdatedAt: params.slotsUpdatedAt,
    });
  } catch (err) {
    if (!matchesSyncMarker(err, GOOGLE_AUTH_EXPIRED)) {
      throw err;
    }
    await removeSessionGoogleToken(email);
    delete params.tokens[email];
    let refreshed: GoogleAccountTokenRecord | null = null;
    try {
      refreshed = await trySilentGoogleToken(params.clientId, email);
    } catch {
      refreshed = null;
    }
    if (!refreshed && params.interactiveOnMissingToken) {
      refreshed = await connectGoogleAccount(params.clientId, email);
    }
    if (!refreshed) {
      throw new Error('Re-authentication required');
    }
    params.tokens[email] = refreshed;
    await setSessionGoogleToken(refreshed);
    return await syncWithGoogleDriveAppData({
      space: params.space,
      localVault: params.localVault,
      slots: params.slots,
      dek: params.dek,
      accessToken: refreshed.accessToken,
      remotePassword: params.remotePassword,
      slotsUpdatedAt: params.slotsUpdatedAt,
    });
  }
}

async function commitSyncedVault(params: {
  snapshotUpdatedAt: number;
  workingVault: VaultPayload;
  latestEnvelope: EncryptedVaultEnvelope;
  adoptedDek?: Uint8Array;
  adoptedSlots?: KeySlot[];
  newlyConnectedSpaceId?: string;
}): Promise<boolean> {
  return withVaultLock(async () => {
    const latest = await getUnlockedVault(false);
    if (!latest) return false;

    clearUnlockedVaultCache();
    if (params.adoptedDek) {
      await setSessionDek(params.adoptedDek);
    }

    const commitDek = params.adoptedDek ?? latest.dek;
    const commitSlots = params.adoptedSlots ?? latest.envelope.slots;
    const commitSlotsUpdatedAt = params.adoptedSlots
      ? (params.latestEnvelope.slotsUpdatedAt ?? Date.now())
      : latest.envelope.slotsUpdatedAt;

    if (latest.envelope.updatedAt === params.snapshotUpdatedAt) {
      const envelopeToSave: EncryptedVaultEnvelope =
        commitSlotsUpdatedAt !== undefined && params.latestEnvelope.slotsUpdatedAt === undefined
          ? { ...params.latestEnvelope, slotsUpdatedAt: commitSlotsUpdatedAt }
          : params.latestEnvelope;
      await saveEncryptedVault(envelopeToSave);
      return true;
    }

    const syncedProviderById = new Map(
      params.workingVault.spaces
        .filter((s) => s.syncProvider)
        .map((s) => [s.id, s.syncProvider!]),
    );
    const { merged } = mergeVaults(latest.payload, params.workingVault);
    const mergedSpaces = merged.spaces.map((s) => {
      const syncedProvider = syncedProviderById.get(s.id);
      if (
        syncedProvider &&
        !s.deletedAt &&
        (s.syncProvider || params.newlyConnectedSpaceId === s.id)
      ) {
        return {
          ...s,
          syncProvider: {
            ...(s.syncProvider ?? syncedProvider),
            remoteFileId: syncedProvider.remoteFileId ?? s.syncProvider?.remoteFileId,
            lastSyncedAt: syncedProvider.lastSyncedAt ?? s.syncProvider?.lastSyncedAt,
          },
        };
      }
      return s;
    });

    const reEncrypted = await encryptVaultPayload(
      commitDek,
      { spaces: mergedSpaces, entries: merged.entries },
      commitSlots,
    );
    const envelopeToSave: EncryptedVaultEnvelope =
      commitSlotsUpdatedAt !== undefined
        ? { ...reEncrypted, slotsUpdatedAt: commitSlotsUpdatedAt }
        : reEncrypted;
    await saveEncryptedVault(envelopeToSave);
    return true;
  });
}

async function runSyncCycle(): Promise<void> {
  if (syncInProgress) return;
  syncInProgress = true;
  let currentStatus: Awaited<ReturnType<typeof loadSyncStatus>> | null = null;
  let connectedAccounts: string[] = [];

  try {
    const unlocked = await getUnlockedVault(false);
    if (!unlocked) return;

    const connectedSpaces = unlocked.payload.spaces.filter(
      (s) => !s.deletedAt && s.syncProvider?.type === 'google-drive-appdata',
    );
    if (connectedSpaces.length === 0) return;

    const granted = await chrome.permissions.contains({ permissions: ['identity'] });
    if (!granted) return;

    currentStatus = await loadSyncStatus();
    connectedAccounts = connectedSpaces.map((s) => s.syncProvider!.accountEmailHint);
    await saveSyncStatus({
      ...currentStatus,
      status: 'syncing',
      needsRemotePassword: false,
      lastError: undefined,
      connectedAccounts,
    });

    const settings = await loadSettings();
    const tokens = await getSessionGoogleTokens();
    const snapshotUpdatedAt = unlocked.envelope.updatedAt;
    let workingVault = unlocked.payload;
    let latestEnvelope = unlocked.envelope;
    let workingDek: Uint8Array = unlocked.dek;
    let workingSlots = unlocked.envelope.slots;
    let workingSlotsUpdatedAt = unlocked.envelope.slotsUpdatedAt;
    let adoptedDek: Uint8Array | undefined;
    let adoptedSlots: KeySlot[] | undefined;

    for (const space of connectedSpaces) {
      const result = await syncSingleSpaceWithRetry({
        space,
        localVault: workingVault,
        slots: workingSlots,
        dek: workingDek,
        slotsUpdatedAt: workingSlotsUpdatedAt,
        clientId: settings.googleOAuthClientId,
        tokens,
        interactiveOnMissingToken: false,
      });
      workingVault = result.mergedVault;
      latestEnvelope = result.envelope;
      if (result.adoptedDek) {
        workingDek = result.adoptedDek;
        adoptedDek = result.adoptedDek;
      }
      if (result.adoptedSlots) {
        workingSlots = result.adoptedSlots;
        adoptedSlots = result.adoptedSlots;
        workingSlotsUpdatedAt = result.envelope.slotsUpdatedAt ?? Date.now();
      }
    }

    const committed = await commitSyncedVault({
      snapshotUpdatedAt,
      workingVault,
      latestEnvelope,
      adoptedDek,
      adoptedSlots,
    });
    if (!committed) return;

    await saveSyncStatus({
      status: 'idle',
      lastSyncedAt: Date.now(),
      needsRemotePassword: false,
      connectedAccounts,
    });
  } catch (err) {
    if (currentStatus) {
      await saveSyncStatus({
        ...currentStatus,
        status: 'error',
        needsRemotePassword: matchesSyncMarker(err, REMOTE_VAULT_PASSPHRASE_REQUIRED),
        lastError: err instanceof Error ? err.message : String(err),
        connectedAccounts,
      });
    }
  } finally {
    syncInProgress = false;
  }
}

async function handleContentMessage(
  msg: ContentToBgMessage,
  sender: chrome.runtime.MessageSender,
): Promise<unknown> {
  const ctx = validateContentSender(sender, chrome.runtime.id);
  if (!ctx.ok) {
    throw new Error(ctx.error);
  }

  switch (msg.type) {
    case 'RECORD_LOGIN_HINT': {
      if (typeof msg.normalizedIdentifier !== 'string') return { ok: false };
      const cleanId = msg.normalizedIdentifier.trim().toLowerCase();
      if (!cleanId || cleanId.length > 256) return { ok: false };
      const mac = await computeIdentifierMac(cleanId);
      const hints = await getSessionLoginHints();
      const filtered = hints.filter(
        (h) => !(h.tabId === ctx.tabId && h.etldPlusOne === ctx.etldPlusOne),
      );
      filtered.push({
        tabId: ctx.tabId,
        etldPlusOne: ctx.etldPlusOne,
        identifierMac: mac,
        expiresAt: Date.now() + BRAND.loginHintTtlMs,
      });
      await setSessionLoginHints(filtered);
      return { ok: true };
    }

    case 'CHECK_ORIGIN_APPROVAL': {
      const pattern = originToMatchPattern(ctx.origin);
      const granted = await chrome.permissions.contains({ origins: [pattern] });
      return { approved: granted, origin: ctx.origin };
    }

    case 'NOTIFY_ORIGIN_APPROVED': {
      const pattern = originToMatchPattern(ctx.origin);
      const granted = await chrome.permissions.contains({ origins: [pattern] });
      if (!granted) {
        return { ok: false };
      }
      await registerOriginScript(ctx.origin);
      return { ok: true };
    }

    case 'OPEN_APPROVE_ORIGIN_TAB': {
      await chrome.tabs.create({
        url: chrome.runtime.getURL(
          `options.html?approveOrigin=${encodeURIComponent(ctx.origin)}#sites`,
        ),
      });
      return { ok: true };
    }

    case 'OPEN_UNLOCK_PROMPT': {
      await setSessionPendingUnlock({ tabId: ctx.tabId });
      try {
        await chrome.action.openPopup();
      } catch {
        try {
          const win = await chrome.windows.create({
            url: chrome.runtime.getURL('popup.html'),
            type: 'popup',
            width: 410,
            height: 610,
            focused: true,
          });
          if (typeof win?.id === 'number') {
            await setSessionPendingUnlock({ tabId: ctx.tabId, windowId: win.id });
          }
        } catch {
          // Ignore if popup/window blocked
        }
      }
      return { ok: true };
    }

    case 'GET_DOMAIN_CANDIDATES': {
      const pattern = originToMatchPattern(ctx.origin);
      const isOriginApproved = await chrome.permissions.contains({ origins: [pattern] });
      const [unlocked, settings] = await Promise.all([getUnlockedVault(), loadSettings()]);

      if (!unlocked) {
        const resp: DomainCandidatesResponse = {
          locked: true,
          etldPlusOne: ctx.etldPlusOne,
          isOriginApproved,
          candidates: [],
          language: settings.language,
        };
        return resp;
      }

      await scheduleAutoLockAlarm();
      const spacesById = new Map(
        unlocked.payload.spaces.filter((s) => !s.deletedAt).map((s) => [s.id, s]),
      );

      const hints = await getSessionLoginHints();
      const activeHint = hints.find(
        (h) => h.tabId === ctx.tabId && h.etldPlusOne === ctx.etldPlusOne,
      );
      const hmacKey = activeHint ? await getSessionHmacCryptoKey() : undefined;
      const pageTextLower =
        typeof msg.pageContextText === 'string'
          ? msg.pageContextText.slice(0, 2000).toLowerCase()
          : '';

      const matchedEntries = unlocked.payload.entries.filter((entry) => {
        if (entry.deletedAt) return false;
        return doesEntryMatchPage(ctx.tabUrl, entry);
      });

      const favoriteIds = new Set<string>();
      const candidates: AutofillCandidate[] = [];
      for (const entry of matchedEntries) {
        if (entry.favorite) favoriteIds.add(entry.id);
        let isExactSessionMatch = false;
        if (activeHint && hmacKey && entry.accountName.trim().length > 0) {
          const entryMac = await computeIdentifierMac(entry.accountName, hmacKey);
          if (entryMac === activeHint.identifierMac) {
            isExactSessionMatch = true;
          }
        }
        if (
          !isExactSessionMatch &&
          entry.accountName.trim().length >= 3 &&
          pageTextLower.includes(entry.accountName.trim().toLowerCase())
        ) {
          isExactSessionMatch = true;
        }

        const space = spacesById.get(entry.spaceId);
        candidates.push({
          id: entry.id,
          issuer: entry.issuer,
          accountName: entry.accountName,
          spaceId: entry.spaceId,
          spaceLabel: space?.label ?? 'Default',
          spaceColor: space?.colorTag ?? '#10b981',
          isExactSessionMatch,
          kind: entry.kind,
          digits: entry.digits,
          period: entry.period,
        });
      }

      // Sort exact session match first, then favorites, then issuer
      candidates.sort((a, b) => {
        if (a.isExactSessionMatch !== b.isExactSessionMatch) {
          return a.isExactSessionMatch ? -1 : 1;
        }
        const aFav = favoriteIds.has(a.id);
        const bFav = favoriteIds.has(b.id);
        if (aFav !== bFav) {
          return aFav ? -1 : 1;
        }
        return a.issuer.localeCompare(b.issuer);
      });

      const resp: DomainCandidatesResponse = {
        locked: false,
        etldPlusOne: ctx.etldPlusOne,
        isOriginApproved,
        candidates,
        language: settings.language,
      };
      return resp;
    }

    case 'REQUEST_OTP_CODE': {
      if (typeof msg.entryId !== 'string' || msg.entryId.length === 0) {
        throw new Error('OTP entry not found');
      }
      return withVaultLock(async () => {
        const unlocked = await getUnlockedVault();
        if (!unlocked) {
          throw new Error('Vault is locked');
        }
        await scheduleAutoLockAlarm();

        const entry = unlocked.payload.entries.find((e) => !e.deletedAt && e.id === msg.entryId);
        if (!entry) {
          throw new Error('OTP entry not found');
        }

        if (!doesEntryMatchPage(ctx.tabUrl, entry)) {
          throw new Error('Domain mismatch: refused to dispense OTP for unauthorized origin');
        }

        // Clear login hint for this tab after code fulfillment
        const hints = await getSessionLoginHints();
        if (hints.some((h) => h.tabId === ctx.tabId)) {
          await setSessionLoginHints(hints.filter((h) => h.tabId !== ctx.tabId));
        }

        if (entry.kind === 'hotp') {
          const nextCounter = entry.counter ?? 0;
          const code = await generateHotp(entry.secretBase32, nextCounter, {
            algorithm: entry.algorithm,
            digits: entry.digits,
            kind: 'hotp',
          });
          const updatedEntries = unlocked.payload.entries.map((e) =>
            e.id === entry.id ? { ...e, counter: nextCounter + 1, updatedAt: Date.now() } : e,
          );
          await persistUpdatedPayload(
            unlocked.dek,
            unlocked.envelope.slots,
            { spaces: unlocked.payload.spaces, entries: updatedEntries },
            unlocked.envelope.slotsUpdatedAt,
          );
          void runSyncCycle();
          const resp: RequestedOtpCodeResponse = {
            code,
            remainingSeconds: 30,
            isNextWindow: false,
            waitMs: 0,
          };
          return resp;
        }

        const guarded = await generateTotpWithGuard(entry.secretBase32, {
          algorithm: entry.algorithm,
          digits: entry.digits,
          period: entry.period,
          kind: entry.kind,
        });
        return guarded satisfies RequestedOtpCodeResponse;
      });
    }

    case 'CHECK_QR_DRAFT_STATUS': {
      const [unlocked, settings] = await Promise.all([getUnlockedVault(), loadSettings()]);
      if (!unlocked) {
        const resp: CapturedQrPreviewResponse = {
          found: true,
          draft: msg.draft,
          isDuplicate: false,
          spaces: [],
          language: settings.language,
          error: 'VAULT_LOCKED',
        };
        return resp;
      }

      const preview = previewDeduplication(unlocked.payload.entries, [msg.draft]);
      const item = preview.items[0]!;
      const activeSpaces = unlocked.payload.spaces
        .filter((s) => !s.deletedAt)
        .map((s) => ({ id: s.id, label: s.label, colorTag: s.colorTag }));

      return {
        found: true,
        draft: item.draft,
        isDuplicate: item.status === 'duplicate',
        existingEntryId: item.existingEntryId,
        existingIssuer: item.existingIssuer,
        existingAccountName: item.existingAccountName,
        spaces: activeSpaces,
        language: settings.language,
      } satisfies CapturedQrPreviewResponse;
    }

    case 'CAPTURE_QR_REGION': {
      const windowId = sender.tab?.windowId;
      if (typeof windowId !== 'number') {
        return { found: false, error: 'Missing windowId' } satisfies CapturedQrPreviewResponse;
      }
      const rect = msg.rect;
      if (
        !rect ||
        typeof rect !== 'object' ||
        !Number.isFinite(rect.left) ||
        !Number.isFinite(rect.top) ||
        !Number.isFinite(rect.width) ||
        !Number.isFinite(rect.height) ||
        rect.width <= 0 ||
        rect.height <= 0
      ) {
        return { found: false, error: 'Invalid QR crop rectangle' } satisfies CapturedQrPreviewResponse;
      }

      try {
        const dataUrl = await chrome.tabs.captureVisibleTab(windowId, { format: 'png' });
        const decodedValues = await decodeQrFromDataUrlRegion(dataUrl, msg.rect);
        const otpUri = decodedValues.find((v) => v.toLowerCase().startsWith('otpauth://'));
        if (!otpUri) {
          return { found: false } satisfies CapturedQrPreviewResponse;
        }

        const draft = parseOtpAuthUri(otpUri);
        draft.allowedDomains = enrichAllowedDomains(
          draft.allowedDomains ?? [],
          draft.issuer,
          ctx.tabUrl,
        );

        const [unlocked, settings] = await Promise.all([getUnlockedVault(), loadSettings()]);
        if (!unlocked) {
          return {
            found: true,
            rawUri: otpUri,
            draft,
            isDuplicate: false,
            spaces: [],
            language: settings.language,
            error: 'VAULT_LOCKED',
          } satisfies CapturedQrPreviewResponse;
        }

        const preview = previewDeduplication(unlocked.payload.entries, [draft]);
        const item = preview.items[0]!;
        const activeSpaces = unlocked.payload.spaces
          .filter((s) => !s.deletedAt)
          .map((s) => ({ id: s.id, label: s.label, colorTag: s.colorTag }));

        return {
          found: true,
          rawUri: otpUri,
          draft: item.draft,
          isDuplicate: item.status === 'duplicate',
          existingEntryId: item.existingEntryId,
          existingIssuer: item.existingIssuer,
          existingAccountName: item.existingAccountName,
          spaces: activeSpaces,
          language: settings.language,
        } satisfies CapturedQrPreviewResponse;
      } catch (err) {
        return {
          found: false,
          error: err instanceof Error ? err.message : String(err),
        } satisfies CapturedQrPreviewResponse;
      }
    }

    case 'ENROLL_QR_ENTRY': {
      return withVaultLock(async () => {
        const unlocked = await getUnlockedVault();
        if (!unlocked) {
          return { ok: false, error: 'Vault is locked' } satisfies EnrollQrEntryResponse;
        }
        await scheduleAutoLockAlarm();

        if (!msg.draft || typeof msg.draft.secretBase32 !== 'string') {
          return {
            ok: false,
            error: 'Invalid Base32 secret (minimum 8 Base32 characters)',
          } satisfies EnrollQrEntryResponse;
        }
        const now = Date.now();
        const normSecret = normalizeBase32(msg.draft.secretBase32);
        if (!isValidBase32(normSecret) || normSecret.length < 8) {
          return {
            ok: false,
            error: 'Invalid Base32 secret (minimum 8 Base32 characters)',
          } satisfies EnrollQrEntryResponse;
        }

        const sanitizedKind = sanitizeKind(msg.draft.kind);
        const sanitizedDraft = {
          ...msg.draft,
          issuer: typeof msg.draft.issuer === 'string' ? msg.draft.issuer : '',
          accountName: typeof msg.draft.accountName === 'string' ? msg.draft.accountName : '',
          secretBase32: normSecret,
          kind: sanitizedKind,
          algorithm: sanitizeAlgorithm(msg.draft.algorithm),
          digits: sanitizeDigits(msg.draft.digits),
          period: sanitizePeriod(msg.draft.period),
          counter: sanitizedKind === 'hotp' ? sanitizeCounter(msg.draft.counter) : undefined,
          allowedDomains: sanitizeStringArray(msg.draft.allowedDomains),
          tags: sanitizeStringArray(msg.draft.tags),
        };

        const preview = previewDeduplication(unlocked.payload.entries, [sanitizedDraft]);
        const first = preview.items[0]!;

        let targetEntry: OtpEntry;
        let nextEntries = [...unlocked.payload.entries];
        let dirty = false;

        const existingTarget =
          first.status === 'duplicate' && first.existingEntryId
            ? nextEntries.find((e) => e.id === first.existingEntryId)
            : undefined;

        if (existingTarget) {
          targetEntry = existingTarget;
          const updatedDomains = enrichAllowedDomains(
            targetEntry.allowedDomains,
            targetEntry.issuer,
            ctx.tabUrl,
          );
          const domainsChanged =
            updatedDomains.length !== targetEntry.allowedDomains.length ||
            updatedDomains.some((d, i) => d !== targetEntry.allowedDomains[i]);
          if (domainsChanged) {
            targetEntry = { ...targetEntry, allowedDomains: updatedDomains, updatedAt: now };
            nextEntries = nextEntries.map((e) => (e.id === targetEntry.id ? targetEntry : e));
            dirty = true;
          }
        } else {
          const targetSpaceId =
            unlocked.payload.spaces.find((s) => !s.deletedAt && s.id === msg.spaceId)?.id ??
            unlocked.payload.spaces.find((s) => !s.deletedAt)?.id ??
            'default';

          targetEntry = {
            id: globalThis.crypto.randomUUID(),
            spaceId: targetSpaceId,
            issuer: sanitizedDraft.issuer.trim() || 'Unknown Service',
            accountName:
              sanitizedDraft.accountName.trim() || sanitizedDraft.issuer.trim() || 'Account',
            secretBase32: normSecret,
            kind: sanitizedDraft.kind,
            algorithm: sanitizedDraft.algorithm,
            digits: sanitizedDraft.digits,
            period: sanitizedDraft.period,
            ...(sanitizedDraft.kind === 'hotp'
              ? { counter: sanitizedDraft.counter ?? 0 }
              : {}),
            allowedDomains: enrichAllowedDomains(
              sanitizedDraft.allowedDomains,
              sanitizedDraft.issuer,
              ctx.tabUrl,
            ),
            tags: sanitizedDraft.tags,
            favorite: false,
            createdAt: now,
            updatedAt: now,
          };
          nextEntries.push(targetEntry);
          dirty = true;
        }

        if (targetEntry.kind === 'hotp') {
          const counter = targetEntry.counter ?? 0;
          const code = await generateHotp(targetEntry.secretBase32, counter, {
            algorithm: targetEntry.algorithm,
            digits: targetEntry.digits,
            kind: 'hotp',
          });
          targetEntry = { ...targetEntry, counter: counter + 1, updatedAt: now };
          nextEntries = nextEntries.map((e) => (e.id === targetEntry.id ? targetEntry : e));
          await persistUpdatedPayload(
            unlocked.dek,
            unlocked.envelope.slots,
            { spaces: unlocked.payload.spaces, entries: nextEntries },
            unlocked.envelope.slotsUpdatedAt,
          );
          void runSyncCycle();
          return {
            ok: true,
            entryId: targetEntry.id,
            code,
            remainingSeconds: 30,
            isNextWindow: false,
            waitMs: 0,
          } satisfies EnrollQrEntryResponse;
        }

        if (dirty) {
          await persistUpdatedPayload(
            unlocked.dek,
            unlocked.envelope.slots,
            { spaces: unlocked.payload.spaces, entries: nextEntries },
            unlocked.envelope.slotsUpdatedAt,
          );
          void runSyncCycle();
        }

        const guarded = await generateTotpWithGuard(targetEntry.secretBase32, {
          algorithm: targetEntry.algorithm,
          digits: targetEntry.digits,
          period: targetEntry.period,
          kind: targetEntry.kind,
        });

        return {
          ok: true,
          entryId: targetEntry.id,
          code: guarded.code,
          remainingSeconds: guarded.remainingSeconds,
          isNextWindow: guarded.isNextWindow,
          waitMs: guarded.waitMs,
        } satisfies EnrollQrEntryResponse;
      });
    }
  }
}

async function handleExtensionMessage(
  msg: ExtensionToBgMessage,
  sender: chrome.runtime.MessageSender,
): Promise<unknown> {
  if (!isTrustedExtensionSender(sender, chrome.runtime.id, chrome.runtime.getURL(''))) {
    throw new Error('Privileged ZeroLatch APIs are restricted to trusted extension pages');
  }

  switch (msg.type) {
    case 'GET_VAULT_STATUS': {
      const envelope = await loadEncryptedVault();
      let dek = await getSessionDek();
      if (!dek || !envelope) {
        clearUnlockedVaultCache();
      } else if (await isSessionIdleExpired()) {
        await lockVault();
        dek = null;
      }
      const syncStatus = await loadSyncStatus();
      const status: VaultStatusResponse = {
        initialized: Boolean(envelope),
        locked: !dek || !envelope,
        hasPrfSlot: Boolean(envelope?.slots.some((s) => s.type === 'webauthn-prf')),
        slots: envelope?.slots ?? [],
        syncStatus,
      };
      return status;
    }

    case 'CREATE_VAULT': {
      if (typeof msg.password !== 'string' || msg.password.length === 0) {
        throw new Error('Password is required');
      }
      return withVaultLock(async () => {
        const existing = await loadEncryptedVault();
        if (existing) {
          throw new Error('Vault is already initialized');
        }
        const settings = await loadSettings();
        const profileName = msg.kdfProfile ?? settings.kdfProfile;
        if (!(profileName in KDF_PROFILES)) {
          throw new Error('Invalid KDF profile');
        }
        const { personal: personalLabel, work: workLabel } = getDefaultSpaceLabels(settings.language);
        const now = Date.now();
        const initialPayload: VaultPayload = {
          spaces: [
            { id: globalThis.crypto.randomUUID(), label: personalLabel, colorTag: '#10b981', updatedAt: now },
            { id: globalThis.crypto.randomUUID(), label: workLabel, colorTag: '#38bdf8', updatedAt: now },
          ],
          entries: [],
        };
        const { envelope, dek } = await createVaultEnvelope(
          initialPayload,
          msg.password,
          KDF_PROFILES[profileName],
        );
        await saveEncryptedVault(envelope);
        await withSettingsLock(() => saveSettings({ kdfProfile: profileName }));
        await setSessionDek(dek);
        setUnlockedVaultCache(dek, envelope, initialPayload);
        await scheduleAutoLockAlarm();
        return { ok: true };
      });
    }

    case 'UNLOCK_VAULT_PASSWORD': {
      if (typeof msg.password !== 'string' || msg.password.length === 0) {
        throw new Error('Password is required');
      }
      return withVaultLock(async () => {
        const envelope = await loadEncryptedVault();
        if (!envelope) throw new Error('Vault has not been initialized');
        const { dek, payload } = await unlockEnvelopeWithPassword(envelope, msg.password);
        await setSessionDek(dek);
        setUnlockedVaultCache(dek, envelope, payload);
        await scheduleAutoLockAlarm();
        void runSyncCycle();
        void resumePendingUnlockTab();
        return { ok: true };
      });
    }

    case 'UNLOCK_VAULT_PRF': {
      if (
        typeof msg.credentialIdBase64Url !== 'string' ||
        msg.credentialIdBase64Url.length === 0 ||
        typeof msg.prfOutputHex !== 'string' ||
        msg.prfOutputHex.length === 0
      ) {
        throw new Error('Invalid WebAuthn PRF unlock payload');
      }
      return withVaultLock(async () => {
        const envelope = await loadEncryptedVault();
        if (!envelope) throw new Error('Vault has not been initialized');
        const { dek, payload } = await unlockEnvelopeWithPrf(
          envelope,
          msg.credentialIdBase64Url,
          hexToBytes(msg.prfOutputHex),
        );
        await setSessionDek(dek);
        setUnlockedVaultCache(dek, envelope, payload);
        await scheduleAutoLockAlarm();
        void runSyncCycle();
        void resumePendingUnlockTab();
        return { ok: true };
      });
    }

    case 'LOCK_VAULT': {
      return withVaultLock(async () => {
        await lockVault();
        return { ok: true };
      });
    }

    case 'TOUCH_ACTIVITY': {
      const unlocked = await getUnlockedVault(true);
      if (unlocked) await scheduleAutoLockAlarm();
      return { ok: Boolean(unlocked) };
    }

    case 'GET_VAULT_SNAPSHOT': {
      const unlocked = await getUnlockedVault();
      if (!unlocked) throw new Error('Vault is locked');
      await scheduleAutoLockAlarm();
      const settings = sanitizeSettings(await loadSettings());
      const syncStatus = await loadSyncStatus();
      return {
        payload: unlocked.payload,
        settings,
        syncStatus,
        slots: unlocked.envelope.slots,
      } satisfies VaultSnapshotResponse;
    }

    case 'ADD_ENTRY': {
      return withVaultLock(async () => {
        const unlocked = await getUnlockedVault();
        if (!unlocked) throw new Error('Vault is locked');
        await scheduleAutoLockAlarm();
        if (!msg.draft || typeof msg.draft.secretBase32 !== 'string') {
          throw new Error('Invalid Base32 secret (minimum 8 Base32 characters)');
        }
        const normSecret = normalizeBase32(msg.draft.secretBase32);
        if (!isValidBase32(normSecret) || normSecret.length < 8) {
          throw new Error('Invalid Base32 secret (minimum 8 Base32 characters)');
        }
        const targetSpaceId =
          unlocked.payload.spaces.find((s) => !s.deletedAt && s.id === msg.spaceId)?.id ??
          unlocked.payload.spaces.find((s) => !s.deletedAt)?.id ??
          msg.spaceId;
        const kind = sanitizeKind(msg.draft.kind);
        const issuer = typeof msg.draft.issuer === 'string' ? msg.draft.issuer.trim() : '';
        const accountName =
          typeof msg.draft.accountName === 'string' ? msg.draft.accountName.trim() : '';
        const now = Date.now();
        const entry: OtpEntry = {
          id: globalThis.crypto.randomUUID(),
          spaceId: targetSpaceId,
          issuer: issuer || 'Unknown Service',
          accountName: accountName || issuer || 'Account',
          secretBase32: normSecret,
          kind,
          algorithm: sanitizeAlgorithm(msg.draft.algorithm),
          digits: sanitizeDigits(msg.draft.digits),
          period: sanitizePeriod(msg.draft.period),
          ...(kind === 'hotp' ? { counter: sanitizeCounter(msg.draft.counter) } : {}),
          allowedDomains: enrichAllowedDomains(sanitizeStringArray(msg.draft.allowedDomains), issuer),
          tags: sanitizeStringArray(msg.draft.tags),
          favorite: Boolean(msg.draft.favorite),
          createdAt: now,
          updatedAt: now,
        };
        await persistUpdatedPayload(
          unlocked.dek,
          unlocked.envelope.slots,
          { spaces: unlocked.payload.spaces, entries: [...unlocked.payload.entries, entry] },
          unlocked.envelope.slotsUpdatedAt,
        );
        void runSyncCycle();
        return { entry };
      });
    }

    case 'UPDATE_ENTRY': {
      return withVaultLock(async () => {
        const unlocked = await getUnlockedVault();
        if (!unlocked) throw new Error('Vault is locked');
        await scheduleAutoLockAlarm();
        if (!msg.entry || typeof msg.entry.id !== 'string' || typeof msg.entry.secretBase32 !== 'string') {
          throw new Error('Invalid OTP entry payload');
        }
        const normSecret = normalizeBase32(msg.entry.secretBase32);
        if (!isValidBase32(normSecret) || normSecret.length < 8) {
          throw new Error('Invalid Base32 secret (minimum 8 Base32 characters)');
        }
        const existing = unlocked.payload.entries.find((e) => e.id === msg.entry.id);
        if (!existing) {
          throw new Error('Entry not found');
        }
        const kind = sanitizeKind(msg.entry.kind);
        const now = Date.now();
        const updated: OtpEntry = {
          ...msg.entry,
          kind,
          algorithm: sanitizeAlgorithm(msg.entry.algorithm),
          digits: sanitizeDigits(msg.entry.digits),
          period: sanitizePeriod(msg.entry.period),
          ...(kind === 'hotp' ? { counter: sanitizeCounter(msg.entry.counter) } : {}),
          allowedDomains: sanitizeStringArray(msg.entry.allowedDomains)
            .map((d) => normalizeDomainEntry(d))
            .filter((d): d is string => Boolean(d)),
          tags: sanitizeStringArray(msg.entry.tags),
          secretBase32: normSecret,
          createdAt: existing.createdAt,
          updatedAt: now,
        };
        await persistUpdatedPayload(
          unlocked.dek,
          unlocked.envelope.slots,
          {
            spaces: unlocked.payload.spaces,
            entries: unlocked.payload.entries.map((e) => (e.id === updated.id ? updated : e)),
          },
          unlocked.envelope.slotsUpdatedAt,
        );
        void runSyncCycle();
        return { entry: updated };
      });
    }

    case 'DELETE_ENTRY': {
      return withVaultLock(async () => {
        const unlocked = await getUnlockedVault();
        if (!unlocked) throw new Error('Vault is locked');
        await scheduleAutoLockAlarm();
        const target = unlocked.payload.entries.find((e) => e.id === msg.entryId);
        if (!target || target.deletedAt) {
          return { ok: true };
        }
        const now = Date.now();
        // Soft-delete with tombstone for conflict-free E2EE sync
        await persistUpdatedPayload(
          unlocked.dek,
          unlocked.envelope.slots,
          {
            spaces: unlocked.payload.spaces,
            entries: unlocked.payload.entries.map((e) =>
              e.id === msg.entryId ? { ...e, deletedAt: now, updatedAt: now } : e,
            ),
          },
          unlocked.envelope.slotsUpdatedAt,
        );
        void runSyncCycle();
        return { ok: true };
      });
    }

    case 'IMPORT_ENTRIES': {
      if (!Array.isArray(msg.entries)) {
        throw new Error('Invalid entries list');
      }
      return withVaultLock(async () => {
        const unlocked = await getUnlockedVault();
        if (!unlocked) throw new Error('Vault is locked');
        await scheduleAutoLockAlarm();
        const enrichedIncoming = msg.entries.map((e) => ({
          ...e,
          allowedDomains: enrichAllowedDomains(e.allowedDomains ?? [], e.issuer),
        }));
        const nextSpaces = Array.isArray(msg.spaces) ? msg.spaces : unlocked.payload.spaces;
        await persistUpdatedPayload(
          unlocked.dek,
          unlocked.envelope.slots,
          { spaces: nextSpaces, entries: enrichedIncoming },
          unlocked.envelope.slotsUpdatedAt,
        );
        void runSyncCycle();
        return { ok: true };
      });
    }

    case 'IMPORT_DRAFTS': {
      if (!Array.isArray(msg.drafts)) {
        throw new Error('Invalid drafts list');
      }
      return withVaultLock(async () => {
        const unlocked = await getUnlockedVault();
        if (!unlocked) throw new Error('Vault is locked');
        await scheduleAutoLockAlarm();

        const targetSpaceId =
          unlocked.payload.spaces.find((s) => !s.deletedAt && s.id === msg.targetSpaceId)?.id ??
          unlocked.payload.spaces.find((s) => !s.deletedAt)?.id;
        if (!targetSpaceId) {
          throw new Error('No active space available for import');
        }

        const validDrafts = msg.drafts
          .map((d) => ({
            ...d,
            secretBase32: normalizeBase32(d.secretBase32),
            allowedDomains: enrichAllowedDomains(d.allowedDomains ?? [], d.issuer),
          }))
          .filter((d) => isValidBase32(d.secretBase32) && d.secretBase32.length >= 8);

        const preview = previewDeduplication(unlocked.payload.entries, validDrafts);
        const applied = applyDeduplicatedImport(unlocked.payload.entries, preview.items, {
          targetSpaceId,
          enrichExisting: msg.enrichExisting,
        });

        await persistUpdatedPayload(
          unlocked.dek,
          unlocked.envelope.slots,
          { spaces: unlocked.payload.spaces, entries: applied.entries },
          unlocked.envelope.slotsUpdatedAt,
        );
        void runSyncCycle();
        return {
          addedCount: applied.addedCount,
          enrichedCount: applied.enrichedCount,
          skippedCount: applied.skippedCount,
        };
      });
    }

    case 'RESTORE_VAULT_ENVELOPE': {
      if (typeof msg.envelopeJson !== 'string' || typeof msg.password !== 'string' || msg.password.length === 0) {
        throw new Error('Invalid backup restore request');
      }
      return withVaultLock(async () => {
        let rawParsed: unknown;
        try {
          rawParsed = JSON.parse(msg.envelopeJson);
        } catch {
          throw new Error('Invalid backup JSON');
        }
        const candidate = rawParsed as Partial<EncryptedVaultEnvelope> | null;
        if (
          !candidate ||
          typeof candidate !== 'object' ||
          candidate.version !== 2 ||
          !Array.isArray(candidate.slots) ||
          candidate.slots.length === 0 ||
          typeof candidate.payloadNonceHex !== 'string' ||
          !/^[0-9a-f]{24}$/i.test(candidate.payloadNonceHex) ||
          typeof candidate.ciphertextBase64 !== 'string' ||
          candidate.ciphertextBase64.length === 0 ||
          typeof candidate.updatedAt !== 'number' ||
          !Number.isFinite(candidate.updatedAt)
        ) {
          throw new Error('Invalid EncryptedVaultEnvelope v2 backup');
        }

        const envelope = candidate as EncryptedVaultEnvelope;
        const { dek } = await unlockEnvelopeWithPassword(envelope, msg.password);
        const payload = await decryptVaultPayload(dek, envelope);
        clearUnlockedVaultCache();
        await saveEncryptedVault(envelope);
        await setSessionDek(dek);
        await scheduleAutoLockAlarm();
        void runSyncCycle();
        return {
          ok: true,
          entryCount: payload.entries.filter((e) => !e.deletedAt).length,
          spaceCount: payload.spaces.filter((s) => !s.deletedAt).length,
        };
      });
    }

    case 'UPSERT_SPACE': {
      if (!msg.space || typeof msg.space.id !== 'string' || !msg.space.label?.trim()) {
        throw new Error('Invalid space payload');
      }
      return withVaultLock(async () => {
        const unlocked = await getUnlockedVault();
        if (!unlocked) throw new Error('Vault is locked');
        await scheduleAutoLockAlarm();
        const sanitizedSpace: AccountSpace = {
          ...msg.space,
          label: msg.space.label.trim(),
          updatedAt:
            typeof msg.space.updatedAt === 'number' && Number.isFinite(msg.space.updatedAt)
              ? msg.space.updatedAt
              : Date.now(),
        };
        const exists = unlocked.payload.spaces.some((s) => s.id === sanitizedSpace.id);
        const nextSpaces = exists
          ? unlocked.payload.spaces.map((s) => (s.id === sanitizedSpace.id ? sanitizedSpace : s))
          : [...unlocked.payload.spaces, sanitizedSpace];
        await persistUpdatedPayload(
          unlocked.dek,
          unlocked.envelope.slots,
          { spaces: nextSpaces, entries: unlocked.payload.entries },
          unlocked.envelope.slotsUpdatedAt,
        );
        void runSyncCycle();
        return { spaces: nextSpaces };
      });
    }

    case 'DELETE_SPACE': {
      return withVaultLock(async () => {
        const unlocked = await getUnlockedVault();
        if (!unlocked) throw new Error('Vault is locked');
        await scheduleAutoLockAlarm();
        const activeSpaces = unlocked.payload.spaces.filter((s) => !s.deletedAt);
        const targetSpace = activeSpaces.find((s) => s.id === msg.spaceId);
        if (!targetSpace) {
          throw new Error('Space not found');
        }
        if (activeSpaces.length <= 1) {
          throw new Error('Cannot delete the last remaining space');
        }
        const now = Date.now();
        const fallbackSpace = activeSpaces.find((s) => s.id !== msg.spaceId)!;
        const nextSpaces: AccountSpace[] = unlocked.payload.spaces.map((s) =>
          s.id === msg.spaceId ? { ...s, deletedAt: now, updatedAt: now } : s,
        );
        const nextEntries = unlocked.payload.entries.map((e) =>
          e.spaceId === msg.spaceId ? { ...e, spaceId: fallbackSpace.id, updatedAt: now } : e,
        );
        await persistUpdatedPayload(
          unlocked.dek,
          unlocked.envelope.slots,
          { spaces: nextSpaces, entries: nextEntries },
          unlocked.envelope.slotsUpdatedAt,
        );
        void runSyncCycle();
        return { ok: true };
      });
    }

    case 'GENERATE_CODE_FOR_ENTRY': {
      return withVaultLock(async () => {
        const unlocked = await getUnlockedVault();
        if (!unlocked) throw new Error('Vault is locked');
        await scheduleAutoLockAlarm();
        const entry = unlocked.payload.entries.find((e) => !e.deletedAt && e.id === msg.entryId);
        if (!entry) throw new Error('Entry not found');
        if (entry.kind === 'hotp') {
          const counter = entry.counter ?? 0;
          const code = await generateHotp(entry.secretBase32, counter, {
            algorithm: entry.algorithm,
            digits: entry.digits,
            kind: 'hotp',
          });
          await persistUpdatedPayload(
            unlocked.dek,
            unlocked.envelope.slots,
            {
              spaces: unlocked.payload.spaces,
              entries: unlocked.payload.entries.map((e) =>
                e.id === entry.id ? { ...e, counter: counter + 1, updatedAt: Date.now() } : e,
              ),
            },
            unlocked.envelope.slotsUpdatedAt,
          );
          void runSyncCycle();
          return { code, remainingSeconds: 30, isNextWindow: false, waitMs: 0 };
        }
        return generateTotpWithGuard(entry.secretBase32, {
          algorithm: entry.algorithm,
          digits: entry.digits,
          period: entry.period,
          kind: entry.kind,
        });
      });
    }

    case 'CHANGE_MASTER_PASSWORD': {
      if (typeof msg.newPassword !== 'string' || msg.newPassword.length === 0) {
        throw new Error('New password is required');
      }
      return withVaultLock(async () => {
        const unlocked = await getUnlockedVault();
        if (!unlocked) throw new Error('Vault is locked');
        await scheduleAutoLockAlarm();
        const settings = await loadSettings();
        const profile = msg.kdfProfile ?? settings.kdfProfile;
        if (!(profile in KDF_PROFILES)) {
          throw new Error('Invalid KDF profile');
        }
        const updated = await replacePasswordSlot(
          unlocked.envelope,
          unlocked.dek,
          msg.newPassword,
          KDF_PROFILES[profile],
        );
        const withSlotTs: EncryptedVaultEnvelope = { ...updated, slotsUpdatedAt: Date.now() };
        clearUnlockedVaultCache();
        await saveEncryptedVault(withSlotTs);
        await withSettingsLock(() => saveSettings({ kdfProfile: profile }));
        void runSyncCycle();
        return { slots: withSlotTs.slots };
      });
    }

    case 'REGISTER_PRF_SLOT': {
      if (
        typeof msg.credentialIdBase64Url !== 'string' ||
        msg.credentialIdBase64Url.length === 0 ||
        typeof msg.prfOutputHex !== 'string' ||
        typeof msg.prfSaltHex !== 'string'
      ) {
        throw new Error('Invalid WebAuthn PRF registration payload');
      }
      return withVaultLock(async () => {
        const unlocked = await getUnlockedVault();
        if (!unlocked) throw new Error('Vault is locked');
        await scheduleAutoLockAlarm();
        const updated = await addWebAuthnPrfSlot(
          unlocked.envelope,
          unlocked.dek,
          msg.credentialIdBase64Url,
          hexToBytes(msg.prfOutputHex),
          hexToBytes(msg.prfSaltHex),
        );
        const withSlotTs: EncryptedVaultEnvelope = { ...updated, slotsUpdatedAt: Date.now() };
        clearUnlockedVaultCache();
        await saveEncryptedVault(withSlotTs);
        void runSyncCycle();
        return { slots: withSlotTs.slots };
      });
    }

    case 'REMOVE_KEY_SLOT': {
      if (typeof msg.slotId !== 'string' || msg.slotId.length === 0) {
        throw new Error('Invalid key slot ID');
      }
      return withVaultLock(async () => {
        const unlocked = await getUnlockedVault();
        if (!unlocked) throw new Error('Vault is locked');
        await scheduleAutoLockAlarm();
        const updated = await removeKeySlot(unlocked.envelope, unlocked.dek, msg.slotId);
        const withSlotTs: EncryptedVaultEnvelope = { ...updated, slotsUpdatedAt: Date.now() };
        clearUnlockedVaultCache();
        await saveEncryptedVault(withSlotTs);
        void runSyncCycle();
        return { slots: withSlotTs.slots };
      });
    }

    case 'GET_SETTINGS': {
      return sanitizeSettings(await loadSettings());
    }

    case 'UPDATE_SETTINGS': {
      if (!msg.patch || typeof msg.patch !== 'object') {
        throw new Error('Invalid settings patch');
      }
      const {
        keepassxcEnabled: _ke,
        keepassxcDatabaseHash: _kh,
        keepassxcKeyPair: _kp,
        ...safePatch
      } = msg.patch;
      const updated = await withSettingsLock(async () => {
        const next = await saveSettings({ ...safePatch, keepassxcEnabled: false });
        if (safePatch.approvedOrigins !== undefined) {
          await syncRegisteredContentScripts(next);
        }
        return next;
      });
      await scheduleAutoLockAlarm();
      return sanitizeSettings(updated);
    }

    case 'VERIFY_VAULT_INTEGRITY': {
      const unlocked = await getUnlockedVault();
      if (!unlocked) throw new Error('Unlock vault to verify cryptographic integrity');
      return verifyEnvelopeIntegrity(unlocked.envelope, unlocked.dek);
    }

    case 'EXPORT_ENCRYPTED_ENVELOPE': {
      const envelope = await loadEncryptedVault();
      if (!envelope) throw new Error('No vault found');
      return envelope;
    }

    case 'TRIGGER_ACTIVE_TAB_SCAN': {
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!activeTab?.id) throw new Error('No active browser tab');
      await injectAndScanTab(activeTab.id, 'manual');
      return { ok: true };
    }

    case 'CONNECT_GOOGLE_DRIVE_SPACE': {
      if (syncInProgress) {
        throw new Error('Sync already in progress');
      }
      syncInProgress = true;
      let currentStatus: Awaited<ReturnType<typeof loadSyncStatus>> | null = null;
      let connectedBefore: string[] = [];

      try {
        const unlocked = await getUnlockedVault();
        if (!unlocked) throw new Error('Vault is locked');
        await scheduleAutoLockAlarm();

        const settings = await loadSettings();
        const space = unlocked.payload.spaces.find((s) => !s.deletedAt && s.id === msg.spaceId);
        if (!space) throw new Error('Space not found');

        currentStatus = await loadSyncStatus();
        connectedBefore = unlocked.payload.spaces
          .filter((s) => !s.deletedAt && s.syncProvider)
          .map((s) => s.syncProvider!.accountEmailHint);

        const tokenRecord = await connectGoogleAccount(settings.googleOAuthClientId);
        await setSessionGoogleToken(tokenRecord);

        const connectedAccounts = Array.from(new Set([...connectedBefore, tokenRecord.email]));
        await saveSyncStatus({
          ...currentStatus,
          status: 'syncing',
          needsRemotePassword: false,
          lastError: undefined,
          connectedAccounts,
        });

        const updatedSpace: AccountSpace = {
          ...space,
          updatedAt: Date.now(),
          syncProvider: {
            type: 'google-drive-appdata',
            accountEmailHint: tokenRecord.email,
          },
        };

        const syncResult = await syncWithGoogleDriveAppData({
          space: updatedSpace,
          localVault: {
            spaces: unlocked.payload.spaces.map((s) => (s.id === space.id ? updatedSpace : s)),
            entries: unlocked.payload.entries,
          },
          slots: unlocked.envelope.slots,
          dek: unlocked.dek,
          accessToken: tokenRecord.accessToken,
          remotePassword: msg.remotePassword,
          slotsUpdatedAt: unlocked.envelope.slotsUpdatedAt,
        });

        const committed = await commitSyncedVault({
          snapshotUpdatedAt: unlocked.envelope.updatedAt,
          workingVault: syncResult.mergedVault,
          latestEnvelope: syncResult.envelope,
          adoptedDek: syncResult.adoptedDek,
          adoptedSlots: syncResult.adoptedSlots,
          newlyConnectedSpaceId: space.id,
        });
        if (!committed) {
          throw new Error('Vault was locked during sync');
        }

        const syncedAt = Date.now();
        await saveSyncStatus({
          status: 'idle',
          lastSyncedAt: syncedAt,
          needsRemotePassword: false,
          connectedAccounts: syncResult.mergedVault.spaces
            .filter((s) => !s.deletedAt && s.syncProvider)
            .map((s) => s.syncProvider!.accountEmailHint),
        });

        return {
          email: tokenRecord.email,
          syncedAt,
        };
      } catch (err) {
        if (currentStatus) {
          await saveSyncStatus({
            ...currentStatus,
            status: 'error',
            needsRemotePassword: matchesSyncMarker(err, REMOTE_VAULT_PASSPHRASE_REQUIRED),
            lastError: err instanceof Error ? err.message : String(err),
            connectedAccounts: connectedBefore,
          });
        }
        throw err;
      } finally {
        syncInProgress = false;
      }
    }

    case 'DISCONNECT_GOOGLE_DRIVE_SPACE': {
      return withVaultLock(async () => {
        const unlocked = await getUnlockedVault();
        if (!unlocked) throw new Error('Vault is locked');
        await scheduleAutoLockAlarm();
        const space = unlocked.payload.spaces.find((s) => s.id === msg.spaceId);
        if (space?.syncProvider?.accountEmailHint) {
          await removeSessionGoogleToken(space.syncProvider.accountEmailHint);
        }
        const nextSpaces = unlocked.payload.spaces.map((s) =>
          s.id === msg.spaceId
            ? { ...s, syncProvider: undefined, updatedAt: Date.now() }
            : s,
        );
        await persistUpdatedPayload(
          unlocked.dek,
          unlocked.envelope.slots,
          { spaces: nextSpaces, entries: unlocked.payload.entries },
          unlocked.envelope.slotsUpdatedAt,
        );
        const remainingAccounts = nextSpaces
          .filter((s) => !s.deletedAt && s.syncProvider)
          .map((s) => s.syncProvider!.accountEmailHint);
        const currentStatus = await loadSyncStatus();
        await saveSyncStatus({
          ...currentStatus,
          connectedAccounts: remainingAccounts,
        });
        return { ok: true };
      });
    }

    case 'SYNC_NOW': {
      if (syncInProgress) {
        throw new Error('Sync already in progress');
      }
      syncInProgress = true;
      let currentStatus: Awaited<ReturnType<typeof loadSyncStatus>> | null = null;
      let connectedAccounts: string[] = [];

      try {
        const unlocked = await getUnlockedVault();
        if (!unlocked) throw new Error('Vault is locked');
        await scheduleAutoLockAlarm();

        const settings = await loadSettings();
        const connectedSpaces = unlocked.payload.spaces.filter(
          (s) => !s.deletedAt && s.syncProvider?.type === 'google-drive-appdata',
        );
        if (connectedSpaces.length === 0) {
          return { synced: 0 };
        }

        const granted = await chrome.permissions.contains({ permissions: ['identity'] });
        if (!granted) {
          throw new Error('Missing "identity" permission. Please grant Google Drive access first.');
        }

        currentStatus = await loadSyncStatus();
        connectedAccounts = connectedSpaces.map((s) => s.syncProvider!.accountEmailHint);
        await saveSyncStatus({
          ...currentStatus,
          status: 'syncing',
          needsRemotePassword: false,
          lastError: undefined,
          connectedAccounts,
        });

        const tokens = await getSessionGoogleTokens();
        const snapshotUpdatedAt = unlocked.envelope.updatedAt;
        let workingVault = unlocked.payload;
        let latestEnvelope = unlocked.envelope;
        let workingDek: Uint8Array = unlocked.dek;
        let workingSlots = unlocked.envelope.slots;
        let workingSlotsUpdatedAt = unlocked.envelope.slotsUpdatedAt;
        let adoptedDek: Uint8Array | undefined;
        let adoptedSlots: KeySlot[] | undefined;
        let syncedCount = 0;

        for (const space of connectedSpaces) {
          const res = await syncSingleSpaceWithRetry({
            space,
            localVault: workingVault,
            slots: workingSlots,
            dek: workingDek,
            slotsUpdatedAt: workingSlotsUpdatedAt,
            clientId: settings.googleOAuthClientId,
            tokens,
            interactiveOnMissingToken: true,
            remotePassword: msg.remotePassword,
          });
          workingVault = res.mergedVault;
          latestEnvelope = res.envelope;
          if (res.adoptedDek) {
            workingDek = res.adoptedDek;
            adoptedDek = res.adoptedDek;
          }
          if (res.adoptedSlots) {
            workingSlots = res.adoptedSlots;
            adoptedSlots = res.adoptedSlots;
            workingSlotsUpdatedAt = res.envelope.slotsUpdatedAt ?? Date.now();
          }
          syncedCount++;
        }

        const committed = await commitSyncedVault({
          snapshotUpdatedAt,
          workingVault,
          latestEnvelope,
          adoptedDek,
          adoptedSlots,
        });
        if (!committed) {
          throw new Error('Vault was locked during sync');
        }

        await saveSyncStatus({
          status: 'idle',
          lastSyncedAt: Date.now(),
          needsRemotePassword: false,
          connectedAccounts,
        });
        return { synced: syncedCount };
      } catch (err) {
        if (currentStatus) {
          await saveSyncStatus({
            ...currentStatus,
            status: 'error',
            needsRemotePassword: matchesSyncMarker(err, REMOTE_VAULT_PASSPHRASE_REQUIRED),
            lastError: err instanceof Error ? err.message : String(err),
            connectedAccounts,
          });
        }
        throw err;
      } finally {
        syncInProgress = false;
      }
    }

    case 'GET_SYNC_STATUS': {
      return loadSyncStatus();
    }

    case 'REGISTER_ORIGIN_SCRIPT': {
      const origin = extractOrigin(msg.origin);
      if (!origin) throw new Error('Invalid origin');
      const updated = await registerOriginScript(origin);
      return { approvedOrigins: updated.approvedOrigins };
    }

    case 'UNREGISTER_ORIGIN_SCRIPT': {
      const origin = extractOrigin(msg.origin);
      if (!origin) throw new Error('Invalid origin');
      const pattern = originToMatchPattern(origin);
      try {
        await chrome.permissions.remove({ origins: [pattern] });
      } catch {
        // Ignore if already revoked
      }
      const updated = await withSettingsLock(async () => {
        const settings = await loadSettings();
        const next = await saveSettings({
          approvedOrigins: settings.approvedOrigins.filter((o) => o !== origin),
        });
        await syncRegisteredContentScripts(next);
        return next;
      });
      return { approvedOrigins: updated.approvedOrigins };
    }

    case 'KEEPASSXC_TEST_ASSOCIATE':
    case 'KEEPASSXC_GET_TOTP_FOR_URL': {
      throw new Error('KeePassXC integration is disabled in ZeroLatch v1.0');
    }

    case 'SYNC_ACTION_ICON': {
      const prefix = msg.dark ? 'icon/dark-' : 'icon/';
      try {
        await chrome.action.setIcon({
          path: {
            16: `${prefix}16.png`,
            32: `${prefix}32.png`,
            48: `${prefix}48.png`,
            128: `${prefix}128.png`,
          },
        });
      } catch {
        // Ignore in test environments lacking chrome.action.setIcon
      }
      return { ok: true };
    }

    default: {
      throw new Error('Unsupported message type');
    }
  }
}

export default defineBackground({
  type: 'module',
  main() {
    void enforceTrustedStorageAccess();
    void ensureSyncAlarm();

    chrome.runtime.onInstalled.addListener(() => {
      void enforceTrustedStorageAccess();
      void syncRegisteredContentScripts();
      void ensureSyncAlarm();
    });

    chrome.runtime.onStartup.addListener(() => {
      void enforceTrustedStorageAccess();
      void syncRegisteredContentScripts();
      void ensureSyncAlarm();
    });

    chrome.alarms.onAlarm.addListener((alarm) => {
      if (alarm.name === BRAND.autolockAlarmName) {
        void withVaultLock(() => lockVault());
      } else if (alarm.name === BRAND.syncAlarmName) {
        void runSyncCycle();
      }
    });

    chrome.idle.onStateChanged.addListener((state) => {
      if (state === 'locked') {
        void loadSettings().then((settings) => {
          if (settings.lockOnOsIdle) {
            return withVaultLock(() => lockVault());
          }
        });
      }
    });

    chrome.tabs.onRemoved.addListener((tabId) => {
      void getSessionLoginHints().then((hints) => {
        if (hints.some((h) => h.tabId === tabId)) {
          return setSessionLoginHints(hints.filter((h) => h.tabId !== tabId));
        }
      });
      void getSessionPendingUnlock().then((pending) => {
        if (pending?.tabId === tabId) {
          return clearSessionPendingUnlock();
        }
      });
    });

    chrome.commands.onCommand.addListener((command) => {
      if (command !== 'trigger-zerolatch') return;
      void chrome.tabs.query({ active: true, currentWindow: true }).then(([tab]) => {
        if (tab?.id) {
          return injectAndScanTab(tab.id, 'manual');
        }
      });
    });

    chrome.runtime.onMessage.addListener((rawMessage: unknown, sender, sendResponse) => {
      if (!rawMessage || typeof rawMessage !== 'object' || !('type' in rawMessage)) {
        return false;
      }

      const msg = rawMessage as ContentToBgMessage | ExtensionToBgMessage;
      const isContentAction =
        msg.type === 'RECORD_LOGIN_HINT' ||
        msg.type === 'GET_DOMAIN_CANDIDATES' ||
        msg.type === 'REQUEST_OTP_CODE' ||
        msg.type === 'CHECK_QR_DRAFT_STATUS' ||
        msg.type === 'CAPTURE_QR_REGION' ||
        msg.type === 'ENROLL_QR_ENTRY' ||
        msg.type === 'CHECK_ORIGIN_APPROVAL' ||
        msg.type === 'NOTIFY_ORIGIN_APPROVED' ||
        msg.type === 'OPEN_APPROVE_ORIGIN_TAB' ||
        msg.type === 'OPEN_UNLOCK_PROMPT';

      const promise = isContentAction
        ? handleContentMessage(msg as ContentToBgMessage, sender)
        : handleExtensionMessage(msg as ExtensionToBgMessage, sender);

      promise
        .then((data) => sendResponse({ ok: true, data }))
        .catch((err) =>
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : String(err),
          }),
        );

      return true;
    });
  },
});

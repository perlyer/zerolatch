import { BRAND } from '../../config/brand';
import { bytesToHex, hexToBytes, randomBytes } from '../crypto/bytes';
import type {
  EncryptedVaultEnvelope,
  GoogleAccountTokenRecord,
  LoginHint,
  SyncStatusSnapshot,
  ZeroLatchSettings,
} from '../types';

export const DEFAULT_SETTINGS: ZeroLatchSettings = {
  autoLockMinutes: BRAND.defaultAutoLockMinutes,
  lockOnOsIdle: false,
  keepUnlockedAcrossRestarts: false,
  clipboardClearSeconds: 30,
  kdfProfile: 'standard',
  theme: 'system',
  language: 'auto',
  privacyBlur: false,
  googleOAuthClientId: '',
  approvedOrigins: [],
  autoDetectAllSites: false,
};

const GOOGLE_TOKENS_KEY = `${BRAND.storagePrefix}google_tokens_v1`;
const PENDING_UNLOCK_KEY = `${BRAND.storagePrefix}pending_unlock_v1`;

export async function enforceTrustedStorageAccess(): Promise<void> {
  if (typeof chrome === 'undefined' || !chrome.storage) return;
  try {
    await chrome.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
  } catch {
    // Supported in Chrome 102+; ignore if running in test mock without setAccessLevel
  }
  try {
    await chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
  } catch {
    // Ignore in environments lacking session.setAccessLevel
  }
}

export async function loadEncryptedVault(): Promise<EncryptedVaultEnvelope | null> {
  const res = await chrome.storage.local.get(BRAND.vaultKey);
  const envelope = res[BRAND.vaultKey] as EncryptedVaultEnvelope | undefined;
  return envelope ?? null;
}

export async function saveEncryptedVault(envelope: EncryptedVaultEnvelope): Promise<void> {
  await chrome.storage.local.set({ [BRAND.vaultKey]: envelope });
}

export async function loadSettings(): Promise<ZeroLatchSettings> {
  const res = await chrome.storage.local.get(BRAND.settingsKey);
  const raw = res[BRAND.settingsKey] as Record<string, unknown> | undefined;
  const {
    keepassxcEnabled: _ke,
    keepassxcDatabaseHash: _kh,
    keepassxcKeyPair: _kp,
    ...stored
  } = raw ?? {};
  return {
    ...DEFAULT_SETTINGS,
    ...(stored as Partial<ZeroLatchSettings>),
    approvedOrigins: Array.isArray(stored.approvedOrigins) ? stored.approvedOrigins : [],
  };
}

export async function saveSettings(
  patch: Partial<ZeroLatchSettings>,
): Promise<ZeroLatchSettings> {
  const current = await loadSettings();
  const next: ZeroLatchSettings = {
    ...current,
    ...patch,
    approvedOrigins: Array.from(new Set(patch.approvedOrigins ?? current.approvedOrigins)),
  };
  await chrome.storage.local.set({ [BRAND.settingsKey]: next });
  return next;
}

export async function loadSyncStatus(): Promise<SyncStatusSnapshot> {
  const res = await chrome.storage.local.get(BRAND.syncMetaKey);
  const stored = res[BRAND.syncMetaKey] as SyncStatusSnapshot | undefined;
  return (
    stored ?? {
      status: 'idle',
      connectedAccounts: [],
    }
  );
}

export async function saveSyncStatus(status: SyncStatusSnapshot): Promise<void> {
  await chrome.storage.local.set({ [BRAND.syncMetaKey]: status });
}

// --- RAM-only chrome.storage.session operations ---

export async function getSessionDek(): Promise<Uint8Array<ArrayBuffer> | null> {
  const res = await chrome.storage.session.get(BRAND.sessionDekKey);
  const hex = res[BRAND.sessionDekKey];
  if (typeof hex !== 'string' || hex.length === 0) return null;
  try {
    const dek = hexToBytes(hex);
    return dek.byteLength === 32 ? dek : null;
  } catch {
    return null;
  }
}

export async function setSessionDek(dek: Uint8Array): Promise<void> {
  await chrome.storage.session.set({
    [BRAND.sessionDekKey]: bytesToHex(dek),
    [BRAND.sessionLastActiveKey]: Date.now(),
  });
}

export async function getPersistedDek(): Promise<Uint8Array<ArrayBuffer> | null> {
  const res = await chrome.storage.local.get(BRAND.persistedSessionDekKey);
  const hex = res[BRAND.persistedSessionDekKey];
  if (typeof hex !== 'string' || hex.length === 0) return null;
  try {
    const dek = hexToBytes(hex);
    return dek.byteLength === 32 ? dek : null;
  } catch {
    return null;
  }
}

export async function setPersistedDek(dek: Uint8Array): Promise<void> {
  await chrome.storage.local.set({
    [BRAND.persistedSessionDekKey]: bytesToHex(dek),
  });
}

export async function clearPersistedDek(): Promise<void> {
  await chrome.storage.local.remove(BRAND.persistedSessionDekKey);
}

export async function clearSessionVault(): Promise<void> {
  await Promise.all([
    chrome.storage.session.remove([
      BRAND.sessionDekKey,
      BRAND.sessionLastActiveKey,
      BRAND.sessionLoginHintsKey,
      BRAND.sessionHmacKey,
      GOOGLE_TOKENS_KEY,
      PENDING_UNLOCK_KEY,
    ]),
    clearPersistedDek(),
  ]);
}

export async function getSessionLastActive(): Promise<number | null> {
  const res = await chrome.storage.session.get(BRAND.sessionLastActiveKey);
  const ts = res[BRAND.sessionLastActiveKey];
  return typeof ts === 'number' && Number.isFinite(ts) ? ts : null;
}

export async function touchSessionActivity(): Promise<void> {
  await chrome.storage.session.set({ [BRAND.sessionLastActiveKey]: Date.now() });
}

export async function getSessionPendingUnlock(): Promise<{ tabId: number; windowId?: number } | null> {
  const res = await chrome.storage.session.get(PENDING_UNLOCK_KEY);
  const raw = res[PENDING_UNLOCK_KEY] as { tabId?: unknown; windowId?: unknown } | undefined;
  if (!raw || typeof raw.tabId !== 'number') return null;
  return typeof raw.windowId === 'number' ? { tabId: raw.tabId, windowId: raw.windowId } : { tabId: raw.tabId };
}

export async function setSessionPendingUnlock(data: { tabId: number; windowId?: number }): Promise<void> {
  await chrome.storage.session.set({ [PENDING_UNLOCK_KEY]: data });
}

export async function clearSessionPendingUnlock(): Promise<void> {
  await chrome.storage.session.remove(PENDING_UNLOCK_KEY);
}

export async function getOrCreateSessionHmacKey(): Promise<Uint8Array<ArrayBuffer>> {
  const res = await chrome.storage.session.get(BRAND.sessionHmacKey);
  const existingHex = res[BRAND.sessionHmacKey];
  if (typeof existingHex === 'string' && existingHex.length === 64) {
    try {
      return hexToBytes(existingHex);
    } catch {
      // Regenerate below if stored value is corrupted
    }
  }
  const fresh = randomBytes(32);
  await chrome.storage.session.set({ [BRAND.sessionHmacKey]: bytesToHex(fresh) });
  return fresh;
}

export async function getSessionLoginHints(): Promise<LoginHint[]> {
  const res = await chrome.storage.session.get(BRAND.sessionLoginHintsKey);
  const list = res[BRAND.sessionLoginHintsKey];
  if (!Array.isArray(list)) return [];
  const now = Date.now();
  return (list as LoginHint[]).filter((h) => h.expiresAt > now);
}

export async function setSessionLoginHints(hints: LoginHint[]): Promise<void> {
  const now = Date.now();
  const active = hints.filter((h) => h.expiresAt > now);
  await chrome.storage.session.set({ [BRAND.sessionLoginHintsKey]: active });
}

export async function getSessionGoogleTokens(): Promise<Record<string, GoogleAccountTokenRecord>> {
  const res = await chrome.storage.session.get(GOOGLE_TOKENS_KEY);
  const raw = res[GOOGLE_TOKENS_KEY];
  if (!raw || typeof raw !== 'object') return {};
  return raw as Record<string, GoogleAccountTokenRecord>;
}

export async function setSessionGoogleToken(record: GoogleAccountTokenRecord): Promise<void> {
  const current = await getSessionGoogleTokens();
  current[record.email.toLowerCase()] = record;
  await chrome.storage.session.set({ [GOOGLE_TOKENS_KEY]: current });
}

export async function removeSessionGoogleToken(email: string): Promise<void> {
  const current = await getSessionGoogleTokens();
  delete current[email.toLowerCase()];
  await chrome.storage.session.set({ [GOOGLE_TOKENS_KEY]: current });
}

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { BRAND } from '../../src/config/brand';
import { bytesToHex, randomBytes } from '../../src/core/crypto/bytes';
import {
  clearSessionVault,
  getPersistedDek,
  getSessionDek,
  loadSettings,
  setPersistedDek,
  setSessionDek,
} from '../../src/core/storage/vaultStore';

function createMemoryStorageArea() {
  const data = new Map<string, unknown>();
  return {
    data,
    get: vi.fn(async (key?: string | string[] | null) => {
      if (key === undefined || key === null) {
        return Object.fromEntries(data.entries());
      }
      const keys = Array.isArray(key) ? key : [key];
      const out: Record<string, unknown> = {};
      for (const k of keys) {
        if (data.has(k)) out[k] = data.get(k);
      }
      return out;
    }),
    set: vi.fn(async (items: Record<string, unknown>) => {
      for (const [k, v] of Object.entries(items)) {
        data.set(k, v);
      }
    }),
    remove: vi.fn(async (key: string | string[]) => {
      const keys = Array.isArray(key) ? key : [key];
      for (const k of keys) {
        data.delete(k);
      }
    }),
    setAccessLevel: vi.fn(async () => undefined),
  };
}

let localArea: ReturnType<typeof createMemoryStorageArea>;
let sessionArea: ReturnType<typeof createMemoryStorageArea>;

beforeEach(() => {
  localArea = createMemoryStorageArea();
  sessionArea = createMemoryStorageArea();
  vi.stubGlobal('chrome', {
    storage: {
      local: localArea,
      session: sessionArea,
    },
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('vaultStore settings defaults, legacy cleanup & persisted DEK hygiene', () => {
  it('returns secure convenience defaults and strips legacy keepassxc fields', async () => {
    const defaults = await loadSettings();
    expect(defaults.autoLockMinutes).toBe(60);
    expect(defaults.lockOnOsIdle).toBe(false);
    expect(defaults.keepUnlockedAcrossRestarts).toBe(false);
    expect(defaults.autoDetectAllSites).toBe(false);

    localArea.data.set(BRAND.settingsKey, {
      autoLockMinutes: 15,
      keepassxcEnabled: true,
      keepassxcDatabaseHash: 'legacy-hash',
      keepassxcKeyPair: { id: 'old', publicKeyBase64: 'a', secretKeyBase64: 'b' },
      approvedOrigins: ['https://github.com'],
    });

    const loaded = (await loadSettings()) as unknown as Record<string, unknown>;
    expect(loaded.autoLockMinutes).toBe(15);
    expect(loaded.approvedOrigins).toEqual(['https://github.com']);
    expect('keepassxcEnabled' in loaded).toBe(false);
    expect('keepassxcDatabaseHash' in loaded).toBe(false);
    expect('keepassxcKeyPair' in loaded).toBe(false);
  });

  it('persists valid 32-byte DEK, rejects malformed values, and wipes both areas on clearSessionVault', async () => {
    const dek = randomBytes(32);
    await setSessionDek(dek);
    await setPersistedDek(dek);

    expect(bytesToHex((await getSessionDek())!)).toBe(bytesToHex(dek));
    expect(bytesToHex((await getPersistedDek())!)).toBe(bytesToHex(dek));

    // Corrupt persisted DEK must fail closed to null
    localArea.data.set(BRAND.persistedSessionDekKey, 'deadbeef');
    expect(await getPersistedDek()).toBeNull();

    // Restore valid persisted DEK and confirm clearSessionVault wipes both RAM and local copy
    await setPersistedDek(dek);
    expect(await getPersistedDek()).not.toBeNull();
    await clearSessionVault();
    expect(await getSessionDek()).toBeNull();
    expect(await getPersistedDek()).toBeNull();
  });
});

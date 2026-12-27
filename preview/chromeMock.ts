import type {
  ExtensionToBgMessage,
  VaultSnapshotResponse,
  VaultStatusResponse,
} from '../src/core/messaging/protocol';
import { generateHotp, generateTotpWithGuard } from '../src/core/otp/totp';
import type {
  AccountSpace,
  LanguagePreference,
  OtpEntry,
  ThemePreference,
  VaultPayload,
  ZeroLatchSettings,
} from '../src/core/types';

export type MockVaultMode = 'unlocked' | 'locked' | 'onboarding';

const now = Date.now();

const INITIAL_SPACES: AccountSpace[] = [
  {
    id: 'sp-personal',
    label: 'Personal',
    colorTag: '#10b981',
    updatedAt: now - 3600_000,
    syncProvider: {
      type: 'google-drive-appdata',
      accountEmailHint: 'alex.personal@gmail.com',
      remoteFileId: 'drive-file-personal-1',
      lastSyncedAt: now - 180_000,
    },
  },
  {
    id: 'sp-work',
    label: 'Work',
    colorTag: '#38bdf8',
    updatedAt: now - 7200_000,
    syncProvider: {
      type: 'google-drive-appdata',
      accountEmailHint: 'alex@company.dev',
      remoteFileId: 'drive-file-work-1',
      lastSyncedAt: now - 600_000,
    },
  },
  {
    id: 'sp-aegis',
    label: 'Aegis',
    colorTag: '#f59e0b',
    updatedAt: now - 86400_000,
  },
];

const INITIAL_ENTRIES: OtpEntry[] = [
  {
    id: 'e-github',
    spaceId: 'sp-work',
    issuer: 'GitHub',
    accountName: 'alex@company.dev',
    secretBase32: 'JBSWY3DPEHPK3PXP',
    kind: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    allowedDomains: ['github.com'],
    tags: ['dev'],
    favorite: true,
    createdAt: now - 500_000,
    updatedAt: now - 500_000,
  },
  {
    id: 'e-github-personal',
    spaceId: 'sp-personal',
    issuer: 'GitHub',
    accountName: 'alex.personal@gmail.com',
    secretBase32: 'GEZDGNBVGY3TQOJQ',
    kind: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    allowedDomains: ['github.com'],
    tags: ['oss'],
    favorite: false,
    createdAt: now - 480_000,
    updatedAt: now - 480_000,
  },
  {
    id: 'e-cloudflare',
    spaceId: 'sp-work',
    issuer: 'Cloudflare',
    accountName: 'infra@company.dev',
    secretBase32: 'MFRGGZDFMZTWQ2LK',
    kind: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    allowedDomains: ['cloudflare.com'],
    tags: ['dns'],
    favorite: true,
    createdAt: now - 450_000,
    updatedAt: now - 450_000,
  },
  {
    id: 'e-aws',
    spaceId: 'sp-work',
    issuer: 'AWS Production',
    accountName: 'root-admin@company.dev',
    secretBase32: 'KRSXG5CTMVRXEZLU',
    kind: 'totp',
    algorithm: 'SHA256',
    digits: 6,
    period: 30,
    allowedDomains: ['aws.amazon.com'],
    tags: ['cloud'],
    favorite: false,
    createdAt: now - 400_000,
    updatedAt: now - 400_000,
  },
  {
    id: 'e-google',
    spaceId: 'sp-personal',
    issuer: 'Google',
    accountName: 'alex.personal@gmail.com',
    secretBase32: 'NB2W45DFOIZA',
    kind: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    allowedDomains: ['google.com'],
    tags: ['mail'],
    favorite: false,
    createdAt: now - 300_000,
    updatedAt: now - 300_000,
  },
  {
    id: 'e-steam',
    spaceId: 'sp-aegis',
    issuer: 'Steam',
    accountName: 'alex_player',
    secretBase32: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
    kind: 'steam',
    algorithm: 'SHA1',
    digits: 5,
    period: 30,
    allowedDomains: ['steampowered.com'],
    tags: ['gaming'],
    favorite: false,
    createdAt: now - 200_000,
    updatedAt: now - 200_000,
  },
];

let vaultMode: MockVaultMode = 'unlocked';
let onOpenOptionsCallback: (() => void) | null = null;

const state: {
  payload: VaultPayload;
  settings: ZeroLatchSettings;
} = {
  payload: {
    spaces: structuredClone(INITIAL_SPACES),
    entries: structuredClone(INITIAL_ENTRIES),
  },
  settings: {
    autoLockMinutes: 60,
    lockOnOsIdle: false,
    keepUnlockedAcrossRestarts: false,
    clipboardClearSeconds: 30,
    kdfProfile: 'standard',
    theme: 'light',
    language: 'auto',
    privacyBlur: false,
    googleOAuthClientId: '',
    approvedOrigins: ['https://github.com', 'https://dash.cloudflare.com'],
    autoDetectAllSites: false,
  },
};

export function setMockVaultMode(mode: MockVaultMode): void {
  vaultMode = mode;
}

export function setMockTheme(theme: ThemePreference): void {
  state.settings.theme = theme;
}

export function setMockLanguage(language: LanguagePreference): void {
  state.settings.language = language;
}

export function setOnOpenOptionsHandler(cb: () => void): void {
  onOpenOptionsCallback = cb;
}

async function handleMessage(msg: ExtensionToBgMessage): Promise<unknown> {
  switch (msg.type) {
    case 'GET_VAULT_STATUS': {
      const resp: VaultStatusResponse = {
        initialized: vaultMode !== 'onboarding',
        locked: vaultMode !== 'unlocked',
        hasPrfSlot: true,
        slots: [
          {
            slotId: 'slot-pwd-preview',
            type: 'argon2id-password',
            kdfParams: { m: 65536, t: 3, p: 1, saltHex: '00'.repeat(16) },
            wrappedDekHex: '00'.repeat(48),
            nonceHex: '00'.repeat(12),
          },
          {
            slotId: 'slot-prf-preview',
            type: 'webauthn-prf',
            credentialIdBase64Url: 'preview-passkey-touchid-credential',
            prfSaltHex: '00'.repeat(32),
            hkdfInfo: 'zerolatch-dek-wrap-v2',
            wrappedDekHex: '00'.repeat(48),
            nonceHex: '00'.repeat(12),
          },
        ],
        syncStatus: {
          status: 'idle',
          lastSyncedAt: now - 180_000,
          connectedAccounts: ['alex.personal@gmail.com', 'alex@company.dev'],
        },
      };
      return resp;
    }

    case 'GET_SETTINGS':
      return structuredClone(state.settings);

    case 'UPDATE_SETTINGS':
      state.settings = { ...state.settings, ...msg.patch };
      return structuredClone(state.settings);

    case 'CREATE_VAULT':
    case 'UNLOCK_VAULT_PASSWORD':
    case 'UNLOCK_VAULT_PRF':
      vaultMode = 'unlocked';
      return { ok: true };

    case 'LOCK_VAULT':
      vaultMode = 'locked';
      return { ok: true };

    case 'GET_VAULT_SNAPSHOT': {
      const resp: VaultSnapshotResponse = {
        payload: structuredClone(state.payload),
        settings: structuredClone(state.settings),
        syncStatus: {
          status: 'idle',
          lastSyncedAt: now - 180_000,
          connectedAccounts: state.payload.spaces
            .filter((s) => !s.deletedAt && s.syncProvider)
            .map((s) => s.syncProvider!.accountEmailHint),
        },
        slots: [
          {
            slotId: 'slot-pwd-preview',
            type: 'argon2id-password',
            kdfParams: { m: 65536, t: 3, p: 1, saltHex: '00'.repeat(16) },
            wrappedDekHex: '00'.repeat(48),
            nonceHex: '00'.repeat(12),
          },
          {
            slotId: 'slot-prf-preview',
            type: 'webauthn-prf',
            credentialIdBase64Url: 'preview-passkey-touchid-credential',
            prfSaltHex: '00'.repeat(32),
            hkdfInfo: 'zerolatch-dek-wrap-v2',
            wrappedDekHex: '00'.repeat(48),
            nonceHex: '00'.repeat(12),
          },
        ],
      };
      return resp;
    }

    case 'ADD_ENTRY': {
      const entry: OtpEntry = {
        id: crypto.randomUUID(),
        spaceId: msg.spaceId,
        issuer: msg.draft.issuer,
        accountName: msg.draft.accountName,
        secretBase32: msg.draft.secretBase32,
        kind: msg.draft.kind,
        algorithm: msg.draft.algorithm,
        digits: msg.draft.digits,
        period: msg.draft.period,
        allowedDomains: msg.draft.allowedDomains ?? [],
        tags: msg.draft.tags ?? [],
        favorite: false,
        createdAt: Date.now(),
        updatedAt: Date.now(),
      };
      state.payload.entries.push(entry);
      return { entry };
    }

    case 'UPDATE_ENTRY': {
      state.payload.entries = state.payload.entries.map((e) =>
        e.id === msg.entry.id ? { ...msg.entry, updatedAt: Date.now() } : e,
      );
      return { entry: msg.entry };
    }

    case 'DELETE_ENTRY': {
      state.payload.entries = state.payload.entries.map((e) =>
        e.id === msg.entryId ? { ...e, deletedAt: Date.now(), updatedAt: Date.now() } : e,
      );
      return { ok: true };
    }

    case 'UPSERT_SPACE': {
      const exists = state.payload.spaces.some((s) => s.id === msg.space.id);
      state.payload.spaces = exists
        ? state.payload.spaces.map((s) => (s.id === msg.space.id ? msg.space : s))
        : [...state.payload.spaces, msg.space];
      return { spaces: state.payload.spaces };
    }

    case 'DELETE_SPACE': {
      state.payload.spaces = state.payload.spaces.map((s) =>
        s.id === msg.spaceId ? { ...s, deletedAt: Date.now(), updatedAt: Date.now() } : s,
      );
      return { ok: true };
    }

    case 'GENERATE_CODE_FOR_ENTRY': {
      const entry = state.payload.entries.find((e) => e.id === msg.entryId);
      if (!entry) throw new Error('Entry not found');
      if (entry.kind === 'hotp') {
        const code = await generateHotp(entry.secretBase32, entry.counter ?? 0, entry);
        return { code, remainingSeconds: 30, isNextWindow: false, waitMs: 0 };
      }
      return generateTotpWithGuard(entry.secretBase32, entry);
    }

    case 'VERIFY_VAULT_INTEGRITY':
      return {
        valid: true,
        entryCount: state.payload.entries.filter((e) => !e.deletedAt).length,
        spaceCount: state.payload.spaces.filter((s) => !s.deletedAt).length,
        slotCount: 2,
        payloadBytes: 2480,
      };

    case 'SYNC_NOW':
      return { synced: 2 };

    case 'REGISTER_ORIGIN_SCRIPT':
      state.settings.approvedOrigins = Array.from(
        new Set([...state.settings.approvedOrigins, msg.origin]),
      );
      return { approvedOrigins: state.settings.approvedOrigins };

    case 'UNREGISTER_ORIGIN_SCRIPT':
      state.settings.approvedOrigins = state.settings.approvedOrigins.filter(
        (o) => o !== msg.origin,
      );
      return { approvedOrigins: state.settings.approvedOrigins };

    case 'IMPORT_DRAFTS': {
      const added: OtpEntry[] = msg.drafts.map((d) => ({
        id: crypto.randomUUID(),
        spaceId: msg.targetSpaceId,
        issuer: d.issuer,
        accountName: d.accountName,
        secretBase32: d.secretBase32,
        kind: d.kind,
        algorithm: d.algorithm,
        digits: d.digits,
        period: d.period,
        ...(d.kind === 'hotp' ? { counter: d.counter ?? 0 } : {}),
        allowedDomains: d.allowedDomains ?? [],
        tags: d.tags ?? [],
        favorite: Boolean(d.favorite),
        createdAt: Date.now(),
        updatedAt: Date.now(),
      }));
      state.payload.entries.push(...added);
      return { addedCount: added.length, enrichedCount: 0, skippedCount: 0 };
    }

    case 'EXPORT_ENCRYPTED_ENVELOPE':
      return {
        version: 2,
        slots: [
          {
            slotId: 'slot-pwd-preview',
            type: 'argon2id-password',
            kdfParams: { m: 65536, t: 3, p: 1, saltHex: '00'.repeat(16) },
            wrappedDekHex: '00'.repeat(48),
            nonceHex: '00'.repeat(12),
          },
        ],
        payloadNonceHex: '00'.repeat(12),
        ciphertextBase64: 'cHJldmlldw==',
        updatedAt: Date.now(),
      };

    case 'CHANGE_MASTER_PASSWORD':
    case 'REMOVE_KEY_SLOT':
      return { slots: [] };

    case 'DISCONNECT_GOOGLE_DRIVE_SPACE':
      state.payload.spaces = state.payload.spaces.map((s) =>
        s.id === msg.spaceId ? { ...s, syncProvider: undefined, updatedAt: Date.now() } : s,
      );
      return { ok: true };

    case 'AUTOFILL_ACTIVE_TAB_ENTRY': {
      const entry = state.payload.entries.find((e) => e.id === msg.entryId);
      if (!entry) throw new Error('Entry not found');
      const res = await generateTotpWithGuard(entry.secretBase32, entry);
      return { filled: true, code: res.code };
    }

    case 'REGISTER_ORIGIN_SCRIPTS_BULK': {
      const existing = new Set(state.settings.approvedOrigins);
      let addedCount = 0;
      for (const origin of msg.origins) {
        if (!existing.has(origin)) {
          existing.add(origin);
          addedCount++;
        }
      }
      state.settings.approvedOrigins = Array.from(existing);
      return { approvedOrigins: state.settings.approvedOrigins, addedCount };
    }

    case 'SET_AUTO_DETECT_ALL_SITES':
      state.settings.autoDetectAllSites = Boolean(msg.enabled);
      return {
        autoDetectAllSites: state.settings.autoDetectAllSites,
        approvedOrigins: state.settings.approvedOrigins,
      };

    case 'TRIGGER_ACTIVE_TAB_SCAN':
    case 'SYNC_ACTION_ICON':
      return { ok: true };

    default:
      return { ok: true };
  }
}

export function installChromeMock(): void {
  const chromeMock = {
    runtime: {
      id: 'zerolatchpreviewextensionid000000',
      getURL: (path: string) => path,
      openOptionsPage: () => {
        onOpenOptionsCallback?.();
        return Promise.resolve();
      },
      sendMessage: async (msg: ExtensionToBgMessage) => {
        try {
          const data = await handleMessage(msg);
          return { ok: true, data };
        } catch (err) {
          return { ok: false, error: err instanceof Error ? err.message : String(err) };
        }
      },
    },
    tabs: {
      query: async () => [{ id: 1, url: 'https://github.com/sessions/two-factor' }],
    },
    permissions: {
      getAll: async () => ({
        permissions: ['storage', 'alarms', 'idle', 'activeTab', 'scripting'],
        origins: state.settings.approvedOrigins.map((o) => `${o}/*`),
      }),
      contains: async () => true,
      request: async () => true,
    },
  };

  (globalThis as unknown as { chrome: typeof chromeMock }).chrome = chromeMock;
}

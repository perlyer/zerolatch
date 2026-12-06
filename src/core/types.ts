export type OtpAlgorithm = 'SHA1' | 'SHA256' | 'SHA512';
export type OtpKind = 'totp' | 'hotp' | 'steam';

export interface AccountSpace {
  id: string; // UUIDv4 профиля (например, "Личный", "Рабочий", "Aegis")
  label: string;
  colorTag: string;
  updatedAt: number;
  deletedAt?: number;
  syncProvider?: {
    type: 'google-drive-appdata';
    accountEmailHint: string;
    remoteFileId?: string;
    lastSyncedAt?: number;
  };
}

export interface OtpEntry {
  id: string; // UUIDv4
  spaceId: string; // Привязка к профилю / учетке
  issuer: string; // Например, "GitHub"
  accountName: string; // Например, "alex.work@company.com"
  secretBase32: string; // Нормализованный RFC 4648 Base32 (uppercase, без пробелов и '=')
  kind: OtpKind;
  algorithm: OtpAlgorithm;
  digits: 5 | 6 | 7 | 8;
  period: number; // По умолчанию 30
  counter?: number; // Для HOTP
  allowedDomains: string[]; // Нормализованные eTLD+1 (из домена захвата QR + словаря issuer + ручных правок)
  tags: string[];
  favorite: boolean;
  createdAt: number;
  updatedAt: number;
  deletedAt?: number; // Tombstone для бесконфликтной E2EE-синхронизации между Mac и ПК
}

export type KeySlot =
  | {
      slotId: string;
      type: 'argon2id-password';
      kdfParams: { m: number; t: number; p: number; saltHex: string };
      wrappedDekHex: string;
      nonceHex: string; // 12 байт (96 бит) для AES-256-GCM
    }
  | {
      slotId: string;
      type: 'webauthn-prf';
      credentialIdBase64Url: string;
      prfSaltHex: string; // 32 байта
      hkdfInfo: 'zerolatch-dek-wrap-v2';
      wrappedDekHex: string;
      nonceHex: string;
    };

export interface EncryptedVaultEnvelope {
  version: 2;
  slots: KeySlot[];
  slotsUpdatedAt?: number;
  payloadNonceHex: string; // 12 байт CSPRNG, генерируется заново при КАЖДОМ сохранении сейфа!
  ciphertextBase64: string; // AES-256-GCM(DEK, UTF8(JSON({ spaces, entries })))
  updatedAt: number;
}

export interface VaultPayload {
  spaces: AccountSpace[];
  entries: OtpEntry[];
}

export type KdfProfileName = 'owasp-min' | 'balanced' | 'standard';
export type ThemePreference = 'system' | 'light' | 'dark';
export type LanguagePreference = 'auto' | 'ru' | 'en' | 'de' | 'es' | 'zh';
export type SupportedLocale = Exclude<LanguagePreference, 'auto'>;

export interface GoogleAccountTokenRecord {
  email: string;
  accessToken: string;
  expiresAt: number;
}

export interface ZeroLatchSettings {
  autoLockMinutes: number;
  lockOnOsIdle: boolean;
  clipboardClearSeconds: number;
  kdfProfile: KdfProfileName;
  theme: ThemePreference;
  language: LanguagePreference;
  privacyBlur: boolean;
  googleOAuthClientId: string;
  approvedOrigins: string[];
  keepassxcEnabled?: boolean;
  keepassxcDatabaseHash?: string;
  keepassxcKeyPair?: {
    id: string;
    publicKeyBase64: string;
    secretKeyBase64: string;
  };
}

export interface LoginHint {
  tabId: number;
  etldPlusOne: string;
  identifierMac: string;
  expiresAt: number;
}

export interface AutofillCandidate {
  id: string;
  issuer: string;
  accountName: string;
  spaceId: string;
  spaceLabel: string;
  spaceColor: string;
  isExactSessionMatch: boolean;
  kind: OtpKind;
  digits: 5 | 6 | 7 | 8;
  period: number;
}

export interface OtpEntryDraft {
  issuer: string;
  accountName: string;
  secretBase32: string;
  kind: OtpKind;
  algorithm: OtpAlgorithm;
  digits: 5 | 6 | 7 | 8;
  period: number;
  counter?: number;
  allowedDomains?: string[];
  tags?: string[];
  favorite?: boolean;
}

export interface SyncStatusSnapshot {
  lastSyncedAt?: number;
  status: 'idle' | 'syncing' | 'error';
  lastError?: string;
  needsRemotePassword?: boolean;
  connectedAccounts: string[];
}

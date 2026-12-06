import type { QrCropRect } from '../qr/scanner';
import type {
  AccountSpace,
  AutofillCandidate,
  EncryptedVaultEnvelope,
  KdfProfileName,
  LanguagePreference,
  OtpEntry,
  OtpEntryDraft,
  SyncStatusSnapshot,
  VaultPayload,
  ZeroLatchSettings,
} from '../types';

export interface DomainCandidatesResponse {
  locked: boolean;
  etldPlusOne: string | null;
  isOriginApproved: boolean;
  candidates: AutofillCandidate[];
  language?: LanguagePreference;
}

export interface RequestedOtpCodeResponse {
  code: string;
  remainingSeconds: number;
  isNextWindow: boolean;
  waitMs: number;
}

export interface CapturedQrPreviewResponse {
  found: boolean;
  rawUri?: string;
  draft?: OtpEntryDraft;
  isDuplicate?: boolean;
  existingEntryId?: string;
  existingIssuer?: string;
  existingAccountName?: string;
  spaces?: Array<{ id: string; label: string; colorTag: string }>;
  language?: LanguagePreference;
  error?: string;
}

export interface EnrollQrEntryResponse {
  ok: boolean;
  entryId?: string;
  code?: string;
  remainingSeconds?: number;
  isNextWindow?: boolean;
  waitMs?: number;
  error?: string;
}

// --- Unprivileged messages allowed from content scripts (strictly domain-scoped) ---
export type ContentToBgMessage =
  | {
      type: 'RECORD_LOGIN_HINT';
      normalizedIdentifier: string;
    }
  | {
      type: 'GET_DOMAIN_CANDIDATES';
      pageContextText: string;
    }
  | {
      type: 'REQUEST_OTP_CODE';
      entryId: string;
    }
  | {
      type: 'CHECK_QR_DRAFT_STATUS';
      draft: OtpEntryDraft;
    }
  | {
      type: 'CAPTURE_QR_REGION';
      rect: QrCropRect;
    }
  | {
      type: 'ENROLL_QR_ENTRY';
      draft: OtpEntryDraft;
      spaceId: string;
    }
  | {
      type: 'CHECK_ORIGIN_APPROVAL';
    }
  | {
      type: 'NOTIFY_ORIGIN_APPROVED';
      origin?: string;
    }
  | {
      type: 'OPEN_APPROVE_ORIGIN_TAB';
    }
  | {
      type: 'OPEN_UNLOCK_PROMPT';
    };

// --- Privileged messages strictly restricted to trusted extension pages (Popup / Options) ---
export type ExtensionToBgMessage =
  | { type: 'GET_VAULT_STATUS' }
  | { type: 'CREATE_VAULT'; password: string; kdfProfile?: KdfProfileName }
  | { type: 'UNLOCK_VAULT_PASSWORD'; password: string }
  | {
      type: 'UNLOCK_VAULT_PRF';
      credentialIdBase64Url: string;
      prfOutputHex: string;
    }
  | { type: 'LOCK_VAULT' }
  | { type: 'GET_VAULT_SNAPSHOT' }
  | { type: 'ADD_ENTRY'; draft: OtpEntryDraft; spaceId: string }
  | { type: 'UPDATE_ENTRY'; entry: OtpEntry }
  | { type: 'DELETE_ENTRY'; entryId: string }
  | { type: 'IMPORT_ENTRIES'; entries: OtpEntry[]; spaces?: AccountSpace[] }
  | { type: 'IMPORT_DRAFTS'; drafts: OtpEntryDraft[]; targetSpaceId: string; enrichExisting: boolean }
  | { type: 'RESTORE_VAULT_ENVELOPE'; envelopeJson: string; password: string }
  | { type: 'UPSERT_SPACE'; space: AccountSpace }
  | { type: 'DELETE_SPACE'; spaceId: string }
  | { type: 'GENERATE_CODE_FOR_ENTRY'; entryId: string }
  | { type: 'CHANGE_MASTER_PASSWORD'; newPassword: string; kdfProfile?: KdfProfileName }
  | {
      type: 'REGISTER_PRF_SLOT';
      credentialIdBase64Url: string;
      prfOutputHex: string;
      prfSaltHex: string;
    }
  | { type: 'REMOVE_KEY_SLOT'; slotId: string }
  | { type: 'GET_SETTINGS' }
  | { type: 'UPDATE_SETTINGS'; patch: Partial<ZeroLatchSettings> }
  | { type: 'VERIFY_VAULT_INTEGRITY' }
  | { type: 'EXPORT_ENCRYPTED_ENVELOPE' }
  | { type: 'TRIGGER_ACTIVE_TAB_SCAN' }
  | { type: 'CONNECT_GOOGLE_DRIVE_SPACE'; spaceId: string; remotePassword?: string }
  | { type: 'DISCONNECT_GOOGLE_DRIVE_SPACE'; spaceId: string }
  | { type: 'SYNC_NOW'; remotePassword?: string }
  | { type: 'GET_SYNC_STATUS' }
  | { type: 'REGISTER_ORIGIN_SCRIPT'; origin: string }
  | { type: 'UNREGISTER_ORIGIN_SCRIPT'; origin: string }
  | { type: 'KEEPASSXC_TEST_ASSOCIATE' }
  | { type: 'KEEPASSXC_GET_TOTP_FOR_URL'; url: string }
  | { type: 'TOUCH_ACTIVITY' }
  | { type: 'SYNC_ACTION_ICON'; dark: boolean };

// --- Background -> Content script triggers ---
export type BgToContentMessage = {
  type: 'ZEROLATCH_SCAN_NOW';
  mode: 'auto' | 'manual';
};

export interface VaultStatusResponse {
  initialized: boolean;
  locked: boolean;
  hasPrfSlot: boolean;
  slots: EncryptedVaultEnvelope['slots'];
  syncStatus: SyncStatusSnapshot;
}

export interface VaultSnapshotResponse {
  payload: VaultPayload;
  settings: ZeroLatchSettings;
  syncStatus: SyncStatusSnapshot;
  slots: EncryptedVaultEnvelope['slots'];
}

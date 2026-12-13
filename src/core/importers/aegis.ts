import { isValidBase32, normalizeBase32 } from '../crypto/base32';
import {
  base64ToBytes,
  bytesToUtf8,
  concatBytes,
  hexToBytes,
  toArrayBuffer,
  wipeBytes,
} from '../crypto/bytes';
import { deriveScrypt } from '../crypto/kdf';
import { normalizeOtpAlgorithm } from '../otp/uri';
import type { OtpEntryDraft, OtpKind } from '../types';

interface AegisSlot {
  type: number; // 1 = password, 2 = biometric
  uuid?: string;
  key: string; // hex encrypted master key
  key_params: {
    nonce: string; // hex
    tag: string; // hex
  };
  n?: number;
  r?: number;
  p?: number;
  salt?: string; // hex
}

interface AegisEntry {
  type?: string;
  name?: string;
  issuer?: string;
  info?: {
    secret?: string;
    algo?: string;
    digits?: number;
    period?: number;
    counter?: number;
  };
  favorite?: boolean;
  groups?: string[];
}

interface AegisFile {
  version?: number;
  header?: {
    slots?: AegisSlot[] | null;
    params?: {
      nonce?: string;
      tag?: string;
    } | null;
  };
  db: string | { version?: number; entries?: AegisEntry[] };
}

function mapKind(raw?: string): OtpKind | null {
  const low = (raw ?? 'totp').toLowerCase();
  if (low === 'totp') return 'totp';
  if (low === 'hotp') return 'hotp';
  if (low === 'steam') return 'steam';
  return null;
}

function parseAegisEntries(entries: AegisEntry[]): OtpEntryDraft[] {
  const out: OtpEntryDraft[] = [];
  for (const item of entries) {
    const kind = mapKind(item.type);
    if (!kind) continue;
    const rawSecret = item.info?.secret ?? '';
    const secretBase32 = normalizeBase32(rawSecret);
    if (!isValidBase32(secretBase32) || secretBase32.length < 8) continue;

    const rawDigits = item.info?.digits ?? (kind === 'steam' ? 5 : 6);
    const digits: 5 | 6 | 7 | 8 =
      rawDigits === 5 || rawDigits === 6 || rawDigits === 7 || rawDigits === 8 ? rawDigits : 6;

    out.push({
      issuer: item.issuer?.trim() || item.name?.trim() || 'Unknown Service',
      accountName: item.name?.trim() || item.issuer?.trim() || 'Account',
      secretBase32,
      kind,
      algorithm: normalizeOtpAlgorithm(item.info?.algo),
      digits: kind === 'steam' ? 5 : digits,
      period: item.info?.period && item.info.period > 0 ? item.info.period : 30,
      ...(kind === 'hotp' ? { counter: item.info?.counter ?? 0 } : {}),
      tags: Array.isArray(item.groups) ? item.groups.filter((g): g is string => typeof g === 'string') : [],
      favorite: Boolean(item.favorite),
    });
  }
  return out;
}

export function isEncryptedAegisJson(jsonText: string): boolean {
  try {
    const parsed = JSON.parse(jsonText) as Partial<AegisFile>;
    return typeof parsed?.db === 'string';
  } catch {
    return false;
  }
}

export async function importAegisJson(
  jsonText: string,
  password?: string,
): Promise<OtpEntryDraft[]> {
  let parsed: AegisFile;
  try {
    parsed = JSON.parse(jsonText) as AegisFile;
  } catch {
    throw new Error('Invalid Aegis export file: could not parse JSON');
  }

  if (typeof parsed.db === 'object' && parsed.db !== null) {
    if (parsed.db.entries !== undefined && !Array.isArray(parsed.db.entries)) {
      throw new Error('Invalid Aegis export: db.entries must be an array');
    }
    return parseAegisEntries(parsed.db.entries ?? []);
  }

  if (typeof parsed.db !== 'string') {
    throw new Error('Invalid Aegis export: missing db field');
  }

  if (!password) {
    throw new Error('Password required to decrypt encrypted Aegis export');
  }

  const slots = parsed.header?.slots ?? [];
  const passwordSlots = slots.filter(
    (s) => s && s.type === 1 && s.salt && s.n && s.r && s.p && s.key && s.key_params?.nonce && s.key_params?.tag,
  );
  if (passwordSlots.length === 0) {
    throw new Error('Encrypted Aegis export contains no password key slots');
  }

  const dbParams = parsed.header?.params;
  if (!dbParams?.nonce || !dbParams?.tag) {
    throw new Error('Encrypted Aegis export is missing header.params nonce/tag');
  }

  let masterKeyBytes: Uint8Array<ArrayBuffer> | null = null;
  for (const slot of passwordSlots) {
    let salt: Uint8Array<ArrayBuffer>;
    let slotKey: Uint8Array<ArrayBuffer>;
    let slotTag: Uint8Array<ArrayBuffer>;
    let slotNonce: Uint8Array<ArrayBuffer>;
    try {
      salt = hexToBytes(slot.salt!);
      slotKey = hexToBytes(slot.key);
      slotTag = hexToBytes(slot.key_params.tag);
      slotNonce = hexToBytes(slot.key_params.nonce);
    } catch {
      continue;
    }

    let derived: Uint8Array<ArrayBuffer>;
    try {
      derived = await deriveScrypt(password, salt, {
        N: slot.n!,
        r: slot.r!,
        p: slot.p!,
        dkLen: 32,
      });
    } catch {
      continue;
    }

    try {
      const kek = await globalThis.crypto.subtle.importKey(
        'raw',
        derived,
        { name: 'AES-GCM', length: 256 },
        false,
        ['decrypt'],
      );
      const wrappedMasterWithTag = concatBytes(slotKey, slotTag);
      const unwrapped = await globalThis.crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: slotNonce,
          tagLength: 128,
        },
        kek,
        wrappedMasterWithTag,
      );
      masterKeyBytes = new Uint8Array(unwrapped);
      break;
    } catch {
      // Try next slot
    } finally {
      wipeBytes(derived);
    }
  }

  if (!masterKeyBytes) {
    throw new Error('Invalid password for encrypted Aegis export');
  }

  let decryptedBytes: Uint8Array | null = null;
  try {
    const masterKey = await globalThis.crypto.subtle.importKey(
      'raw',
      masterKeyBytes,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt'],
    );
    const dbCipherAndTag = concatBytes(base64ToBytes(parsed.db), hexToBytes(dbParams.tag));
    const decryptedDb = await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(hexToBytes(dbParams.nonce)),
        tagLength: 128,
      },
      masterKey,
      dbCipherAndTag,
    );
    decryptedBytes = new Uint8Array(decryptedDb);
    let dbObj: { entries?: AegisEntry[] };
    try {
      dbObj = JSON.parse(bytesToUtf8(decryptedBytes)) as {
        entries?: AegisEntry[];
      };
    } catch {
      throw new Error('Decrypted Aegis vault contains invalid JSON');
    }
    if (dbObj.entries !== undefined && !Array.isArray(dbObj.entries)) {
      throw new Error('Decrypted Aegis vault has invalid entries format');
    }
    return parseAegisEntries(dbObj.entries ?? []);
  } finally {
    if (decryptedBytes) wipeBytes(decryptedBytes);
    wipeBytes(masterKeyBytes);
  }
}

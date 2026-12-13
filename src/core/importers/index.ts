import { wipeBytes } from '../crypto/bytes';
import {
  VaultCorruptedError,
  VaultWrongPasswordError,
  unlockEnvelopeWithPassword,
} from '../crypto/envelope';
import type { EncryptedVaultEnvelope, OtpEntryDraft } from '../types';
import { importAegisJson, isEncryptedAegisJson } from './aegis';
import { importEnteAuth, isEncryptedEnteExport, parseOtpAuthLines } from './ente';
import { parseGoogleMigrationUri } from './googleMigration';
import { importBitwardenJson, importProtonAuthenticatorJson } from './protonBitwarden';
import { importTwoFasJson, isEncryptedTwoFasJson } from './twofas';

export type ImportFormat =
  | 'zerolatch-envelope'
  | 'google-migration'
  | 'aegis'
  | 'twofas'
  | 'ente'
  | 'proton'
  | 'bitwarden'
  | 'otpauth-list';

const MAX_IMPORT_CHARS = 20 * 1024 * 1024; // 20 MB upper bound

function assertImportSizeWithinBounds(content: string): void {
  if (typeof content !== 'string') {
    throw new TypeError('Import content must be a string');
  }
  if (content.length > MAX_IMPORT_CHARS) {
    throw new Error('Import file is too large (maximum 20 MB)');
  }
}

export function detectImportFormat(content: string, filename = ''): ImportFormat {
  assertImportSizeWithinBounds(content);
  const trimmed = content.trim();
  const lowerName = filename.toLowerCase();

  if (trimmed.toLowerCase().startsWith('otpauth-migration://')) {
    return 'google-migration';
  }
  if (lowerName.endsWith('.2fas')) {
    return 'twofas';
  }

  if (trimmed.startsWith('{')) {
    let obj: Record<string, unknown>;
    try {
      obj = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      throw new Error('Invalid JSON export file: could not parse JSON');
    }
    if (
      obj &&
      typeof obj === 'object' &&
      obj.version === 2 &&
      Array.isArray(obj.slots) &&
      typeof obj.ciphertextBase64 === 'string'
    ) {
      return 'zerolatch-envelope';
    }
    if ('header' in obj && 'db' in obj) return 'aegis';
    if ('services' in obj || 'servicesEncrypted' in obj) return 'twofas';
    if ('encryptedData' in obj && 'kdfParams' in obj && 'encryptionNonce' in obj) return 'ente';
    if ('items' in obj && Array.isArray(obj.items)) return 'bitwarden';
    if ('entries' in obj && Array.isArray(obj.entries)) return 'proton';
  }

  if (trimmed.toLowerCase().includes('otpauth://')) {
    return 'otpauth-list';
  }

  throw new Error('Unrecognized 2FA export format');
}

export function requiresDecryptionPassword(content: string, format: ImportFormat): boolean {
  if (format === 'zerolatch-envelope') return true;
  if (format === 'aegis') return isEncryptedAegisJson(content);
  if (format === 'twofas') return isEncryptedTwoFasJson(content);
  if (format === 'ente') return isEncryptedEnteExport(content);
  return false;
}

async function importZeroLatchEnvelope(content: string, password?: string): Promise<OtpEntryDraft[]> {
  if (!password) {
    throw new Error('Password required to decrypt ZeroLatch backup envelope');
  }

  let envelope: EncryptedVaultEnvelope;
  try {
    envelope = JSON.parse(content) as EncryptedVaultEnvelope;
  } catch {
    throw new Error('Invalid ZeroLatch backup file: could not parse JSON');
  }

  if (
    !envelope ||
    typeof envelope !== 'object' ||
    envelope.version !== 2 ||
    !Array.isArray(envelope.slots) ||
    typeof envelope.ciphertextBase64 !== 'string' ||
    typeof envelope.payloadNonceHex !== 'string'
  ) {
    throw new Error('Invalid ZeroLatch backup envelope structure');
  }

  let dek: Uint8Array | null = null;
  try {
    const unlocked = await unlockEnvelopeWithPassword(envelope, password);
    dek = unlocked.dek;
    return unlocked.payload.entries
      .filter((entry) => !entry.deletedAt)
      .map((entry) => ({
        issuer: entry.issuer,
        accountName: entry.accountName,
        secretBase32: entry.secretBase32,
        kind: entry.kind,
        algorithm: entry.algorithm,
        digits: entry.digits,
        period: entry.period,
        ...(entry.counter !== undefined ? { counter: entry.counter } : {}),
        allowedDomains: [...(entry.allowedDomains ?? [])],
        tags: [...(entry.tags ?? [])],
        favorite: Boolean(entry.favorite),
      }));
  } catch (err) {
    if (err instanceof VaultWrongPasswordError) {
      throw new Error('Invalid password for ZeroLatch backup envelope');
    }
    if (err instanceof VaultCorruptedError) {
      throw new Error('Corrupted or invalid ZeroLatch backup envelope');
    }
    throw err;
  } finally {
    if (dek) wipeBytes(dek);
  }
}

export async function importFromContent(
  content: string,
  options: {
    format?: ImportFormat;
    filename?: string;
    password?: string;
    filePassword?: string;
  } = {},
): Promise<{ format: ImportFormat; entries: OtpEntryDraft[] }> {
  assertImportSizeWithinBounds(content);
  const format = options.format ?? detectImportFormat(content, options.filename);
  const password = options.password ?? options.filePassword;

  switch (format) {
    case 'zerolatch-envelope':
      return { format, entries: await importZeroLatchEnvelope(content, password) };
    case 'google-migration': {
      const entries: OtpEntryDraft[] = [];
      for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (line.toLowerCase().startsWith('otpauth-migration://')) {
          entries.push(...parseGoogleMigrationUri(line).entries);
        }
      }
      return { format, entries };
    }
    case 'aegis':
      return { format, entries: await importAegisJson(content, password) };
    case 'twofas':
      return { format, entries: await importTwoFasJson(content, password) };
    case 'ente':
      return { format, entries: await importEnteAuth(content, password) };
    case 'proton':
      return { format, entries: importProtonAuthenticatorJson(content) };
    case 'bitwarden':
      return { format, entries: importBitwardenJson(content) };
    case 'otpauth-list':
      return { format, entries: parseOtpAuthLines(content) };
  }
}

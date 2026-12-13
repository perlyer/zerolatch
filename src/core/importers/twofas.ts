import { isValidBase32, normalizeBase32 } from '../crypto/base32';
import {
  base64ToBytes,
  bytesToUtf8,
  utf8ToBytes,
  wipeBytes,
} from '../crypto/bytes';
import { normalizeOtpAlgorithm } from '../otp/uri';
import type { OtpEntryDraft, OtpKind } from '../types';

interface TwoFasService {
  name?: string;
  secret?: string;
  otp?: {
    label?: string;
    account?: string;
    issuer?: string;
    digits?: number;
    period?: number;
    algorithm?: string;
    tokenType?: string;
    counter?: number;
  };
}

interface TwoFasFile {
  services?: TwoFasService[];
  servicesEncrypted?: string;
  schemaVersion?: number;
}

function mapKind(raw?: string): OtpKind {
  const up = (raw ?? 'TOTP').toUpperCase();
  if (up === 'HOTP') return 'hotp';
  if (up === 'STEAM') return 'steam';
  return 'totp';
}

function parseServices(services: TwoFasService[]): OtpEntryDraft[] {
  const out: OtpEntryDraft[] = [];
  for (const svc of services) {
    const secretBase32 = normalizeBase32(svc.secret ?? '');
    if (!isValidBase32(secretBase32) || secretBase32.length < 8) continue;

    const kind = mapKind(svc.otp?.tokenType);
    const rawDigits = svc.otp?.digits ?? (kind === 'steam' ? 5 : 6);
    const digits: 5 | 6 | 7 | 8 =
      rawDigits === 5 || rawDigits === 6 || rawDigits === 7 || rawDigits === 8 ? rawDigits : 6;

    const issuer = svc.otp?.issuer?.trim() || svc.name?.trim() || 'Unknown Service';
    const accountName =
      svc.otp?.account?.trim() || svc.otp?.label?.trim() || svc.name?.trim() || issuer;

    out.push({
      issuer,
      accountName,
      secretBase32,
      kind,
      algorithm: normalizeOtpAlgorithm(svc.otp?.algorithm),
      digits: kind === 'steam' ? 5 : digits,
      period: svc.otp?.period && svc.otp.period > 0 ? svc.otp.period : 30,
      ...(kind === 'hotp' ? { counter: svc.otp?.counter ?? 0 } : {}),
    });
  }
  return out;
}

export function isEncryptedTwoFasJson(jsonText: string): boolean {
  try {
    const parsed = JSON.parse(jsonText) as Partial<TwoFasFile>;
    return typeof parsed?.servicesEncrypted === 'string' && parsed.servicesEncrypted.length > 0;
  } catch {
    return false;
  }
}

/**
 * Imports 2FAS (.2fas) plaintext or encrypted exports.
 * Encrypted format: `servicesEncrypted` = "<dataWithTagB64>:<saltB64>:<ivB64>"
 * derived via PBKDF2-HMAC-SHA256 (10,000 iterations) + AES-256-GCM.
 */
export async function importTwoFasJson(
  jsonText: string,
  password?: string,
): Promise<OtpEntryDraft[]> {
  let parsed: TwoFasFile;
  try {
    parsed = JSON.parse(jsonText) as TwoFasFile;
  } catch {
    throw new Error('Invalid .2fas export file: could not parse JSON');
  }

  if (Array.isArray(parsed.services) && !parsed.servicesEncrypted) {
    return parseServices(parsed.services);
  }

  if (!parsed.servicesEncrypted) {
    throw new Error('Invalid .2fas export: missing services and servicesEncrypted');
  }

  if (!password) {
    throw new Error('Password required to decrypt encrypted .2fas export');
  }

  const parts = parsed.servicesEncrypted.split(':');
  if (parts.length !== 3) {
    throw new Error('Unsupported 2FAS encrypted payload format');
  }
  const [cipherB64, saltB64, ivB64] = parts as [string, string, string];
  let cipherBytes: Uint8Array<ArrayBuffer>;
  let saltBytes: Uint8Array<ArrayBuffer>;
  let ivBytes: Uint8Array<ArrayBuffer>;
  try {
    cipherBytes = base64ToBytes(cipherB64);
    saltBytes = base64ToBytes(saltB64);
    ivBytes = base64ToBytes(ivB64);
  } catch {
    throw new Error('Invalid base64 encoding in encrypted .2fas payload');
  }
  if (saltBytes.byteLength === 0 || ivBytes.byteLength === 0 || cipherBytes.byteLength < 17) {
    throw new Error('Corrupted 2FAS encrypted payload lengths');
  }

  const passwordBytes = utf8ToBytes(password);
  let keyMaterial: CryptoKey;
  try {
    keyMaterial = await globalThis.crypto.subtle.importKey(
      'raw',
      passwordBytes,
      'PBKDF2',
      false,
      ['deriveKey'],
    );
  } finally {
    wipeBytes(passwordBytes);
  }

  const aesKey = await globalThis.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: 10_000,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );

  let decrypted: ArrayBuffer;
  try {
    decrypted = await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: ivBytes, tagLength: 128 },
      aesKey,
      cipherBytes,
    );
  } catch {
    throw new Error('Invalid password for encrypted .2fas export');
  }

  const decryptedBytes = new Uint8Array(decrypted);
  let services: TwoFasService[];
  try {
    services = JSON.parse(bytesToUtf8(decryptedBytes)) as TwoFasService[];
  } catch {
    throw new Error('Decrypted 2FAS payload contains invalid JSON');
  } finally {
    wipeBytes(decryptedBytes);
  }
  if (!Array.isArray(services)) {
    throw new Error('Decrypted 2FAS payload is not a services array');
  }
  return parseServices(services);
}

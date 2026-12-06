import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { base64ToBytes, bytesToUtf8, wipeBytes } from '../crypto/bytes';
import { deriveArgon2id } from '../crypto/kdf';
import { parseOtpAuthUri } from '../otp/uri';
import type { OtpEntryDraft } from '../types';

interface EnteEncryptedExport {
  version?: number;
  kdfParams?: {
    memLimit?: number; // bytes or KiB depending on export version
    opsLimit?: number;
    salt?: string; // base64
  };
  encryptedData?: string; // base64
  encryptionNonce?: string; // base64 (24 bytes)
}

export function parseOtpAuthLines(text: string): OtpEntryDraft[] {
  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.toLowerCase().startsWith('otpauth://'));

  const out: OtpEntryDraft[] = [];
  for (const line of lines) {
    try {
      out.push(parseOtpAuthUri(line));
    } catch {
      // Skip malformed line in bulk export
    }
  }
  return out;
}

export function isEncryptedEnteExport(content: string): boolean {
  const trimmed = content.trim();
  if (!trimmed.startsWith('{')) return false;
  try {
    const parsed = JSON.parse(trimmed) as Partial<EnteEncryptedExport>;
    return (
      typeof parsed.encryptedData === 'string' &&
      typeof parsed.encryptionNonce === 'string' &&
      Boolean(parsed.kdfParams?.salt)
    );
  } catch {
    return false;
  }
}

/**
 * Imports Ente Auth exports:
 * - Plaintext `otpauth://` URI list
 * - Encrypted JSON export (Argon2id + XChaCha20-Poly1305)
 */
export async function importEnteAuth(
  content: string,
  password?: string,
): Promise<OtpEntryDraft[]> {
  const trimmed = content.trim();
  if (!trimmed.startsWith('{')) {
    const drafts = parseOtpAuthLines(trimmed);
    if (drafts.length === 0) {
      throw new Error('No valid otpauth:// URIs found in Ente plaintext export');
    }
    return drafts;
  }

  let parsed: EnteEncryptedExport;
  try {
    parsed = JSON.parse(trimmed) as EnteEncryptedExport;
  } catch {
    throw new Error('Invalid Ente Auth JSON file: could not parse JSON');
  }
  if (!parsed.encryptedData || !parsed.encryptionNonce || !parsed.kdfParams?.salt) {
    throw new Error('Unsupported Ente Auth JSON structure');
  }
  if (!password) {
    throw new Error('Password required to decrypt encrypted Ente Auth export');
  }

  const salt = base64ToBytes(parsed.kdfParams.salt);
  const nonce = base64ToBytes(parsed.encryptionNonce);
  const ciphertext = base64ToBytes(parsed.encryptedData);

  // Ente exports memLimit in bytes (e.g. 67108864 = 64 MiB); @noble/hashes expects KiB
  const rawMem = parsed.kdfParams.memLimit ?? 65536 * 1024;
  const memKib = rawMem >= 1024 * 1024 ? Math.round(rawMem / 1024) : rawMem;
  const ops = parsed.kdfParams.opsLimit ?? 3;

  const key = await deriveArgon2id(password, salt, { m: memKib, t: ops, p: 1 }, 32);
  try {
    const cipher = xchacha20poly1305(key, nonce);
    const plaintext = cipher.decrypt(ciphertext);
    const decoded = bytesToUtf8(plaintext);
    const drafts = parseOtpAuthLines(decoded);
    if (drafts.length === 0) {
      throw new Error('Decrypted Ente payload contained no valid otpauth:// entries');
    }
    return drafts;
  } catch (err) {
    if (err instanceof Error && err.message.includes('no valid otpauth')) {
      throw err;
    }
    throw new Error('Invalid password or corrupted Ente Auth export');
  } finally {
    wipeBytes(key);
  }
}

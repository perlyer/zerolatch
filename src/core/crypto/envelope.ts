import { BRAND } from '../../config/brand';
import type { EncryptedVaultEnvelope, KeySlot, VaultPayload } from '../types';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  bytesToUtf8,
  hexToBytes,
  randomBytes,
  utf8ToBytes,
  wipeBytes,
} from './bytes';
import {
  type Argon2idParams,
  KDF_PROFILES,
  deriveArgon2id,
  deriveWebAuthnKek,
} from './kdf';

const MAX_ARGON2_MEMORY_KIB = 1_048_576; // 1 GiB upper bound against DoS slots
const MAX_ARGON2_TIME = 64;
const MAX_ARGON2_PARALLELISM = 16;

function isValidArgon2Params(params: Argon2idParams): boolean {
  return (
    Boolean(params) &&
    Number.isInteger(params.p) &&
    params.p >= 1 &&
    params.p <= MAX_ARGON2_PARALLELISM &&
    Number.isInteger(params.t) &&
    params.t >= 1 &&
    params.t <= MAX_ARGON2_TIME &&
    Number.isInteger(params.m) &&
    params.m >= 8 * params.p &&
    params.m <= MAX_ARGON2_MEMORY_KIB
  );
}

function assertValidDek(dek: Uint8Array): void {
  if (!(dek instanceof Uint8Array) || dek.byteLength !== 32) {
    throw new Error('DEK must be 256 bits (32 bytes)');
  }
}

async function withWipedBufferSource<T>(
  bytes: Uint8Array,
  fn: (buf: Uint8Array<ArrayBuffer>) => Promise<T>,
): Promise<T> {
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return fn(bytes as Uint8Array<ArrayBuffer>);
  }
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  try {
    return await fn(copy);
  } finally {
    wipeBytes(copy);
  }
}

export class VaultWrongPasswordError extends Error {
  constructor(message = 'Invalid master password') {
    super(message);
    this.name = 'VaultWrongPasswordError';
  }
}

export class VaultCorruptedError extends Error {
  constructor(message = 'Vault data is corrupted or malformed') {
    super(message);
    this.name = 'VaultCorruptedError';
  }
}

async function importAesGcmKey(rawKeyBytes: Uint8Array, usages: KeyUsage[]): Promise<CryptoKey> {
  assertValidDek(rawKeyBytes);
  return withWipedBufferSource(rawKeyBytes, (keyBuf) =>
    globalThis.crypto.subtle.importKey(
      'raw',
      keyBuf,
      { name: 'AES-GCM', length: 256 },
      false,
      usages,
    ),
  );
}

async function aesGcmEncrypt(
  rawKeyBytes: Uint8Array,
  plaintext: Uint8Array,
  nonce: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  if (nonce.byteLength !== 12) {
    throw new Error('AES-GCM nonce must be 12 bytes');
  }
  const key = await importAesGcmKey(rawKeyBytes, ['encrypt']);
  return withWipedBufferSource(nonce, (nonceBuf) =>
    withWipedBufferSource(plaintext, async (plainBuf) => {
      const encrypted = await globalThis.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonceBuf, tagLength: 128 },
        key,
        plainBuf,
      );
      return new Uint8Array(encrypted);
    }),
  );
}

async function aesGcmDecrypt(
  rawKeyBytes: Uint8Array,
  ciphertext: Uint8Array,
  nonce: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  if (nonce.byteLength !== 12) {
    throw new VaultCorruptedError('Invalid AES-GCM nonce length');
  }
  const key = await importAesGcmKey(rawKeyBytes, ['decrypt']);
  return withWipedBufferSource(nonce, (nonceBuf) =>
    withWipedBufferSource(ciphertext, async (cipherBuf) => {
      const decrypted = await globalThis.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: nonceBuf, tagLength: 128 },
        key,
        cipherBuf,
      );
      return new Uint8Array(decrypted);
    }),
  );
}

function assertValidPayload(raw: unknown): VaultPayload {
  if (!raw || typeof raw !== 'object') {
    throw new VaultCorruptedError('Decrypted vault payload is not an object');
  }
  const obj = raw as Partial<VaultPayload>;
  if (!Array.isArray(obj.spaces) || !Array.isArray(obj.entries)) {
    throw new VaultCorruptedError('Decrypted vault payload is missing spaces or entries');
  }
  return {
    spaces: obj.spaces,
    entries: obj.entries,
  };
}

export async function createPasswordSlot(
  dek: Uint8Array,
  password: string,
  params: Argon2idParams = KDF_PROFILES.standard,
): Promise<Extract<KeySlot, { type: 'argon2id-password' }>> {
  assertValidDek(dek);
  if (typeof password !== 'string') {
    throw new TypeError('Master password must be a string');
  }
  if (!isValidArgon2Params(params)) {
    throw new RangeError('Invalid Argon2id parameters');
  }

  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const kek = await deriveArgon2id(password, salt, params, 32);
  try {
    const wrappedDek = await aesGcmEncrypt(kek, dek, nonce);
    return {
      slotId: globalThis.crypto.randomUUID(),
      type: 'argon2id-password',
      kdfParams: {
        m: params.m,
        t: params.t,
        p: params.p,
        saltHex: bytesToHex(salt),
      },
      wrappedDekHex: bytesToHex(wrappedDek),
      nonceHex: bytesToHex(nonce),
    };
  } finally {
    wipeBytes(kek);
  }
}

export async function createWebAuthnPrfSlot(
  dek: Uint8Array,
  credentialIdBase64Url: string,
  prfOutput: Uint8Array,
  prfSalt: Uint8Array,
): Promise<Extract<KeySlot, { type: 'webauthn-prf' }>> {
  assertValidDek(dek);
  if (typeof credentialIdBase64Url !== 'string' || credentialIdBase64Url.length === 0) {
    throw new Error('WebAuthn credential ID must be a non-empty string');
  }
  const nonce = randomBytes(12);
  const kek = await deriveWebAuthnKek(prfOutput, prfSalt, BRAND.hkdfInfo);
  try {
    const wrappedDek = await aesGcmEncrypt(kek, dek, nonce);
    return {
      slotId: globalThis.crypto.randomUUID(),
      type: 'webauthn-prf',
      credentialIdBase64Url,
      prfSaltHex: bytesToHex(prfSalt),
      hkdfInfo: BRAND.hkdfInfo,
      wrappedDekHex: bytesToHex(wrappedDek),
      nonceHex: bytesToHex(nonce),
    };
  } finally {
    wipeBytes(kek);
  }
}

export async function encryptVaultPayload(
  dek: Uint8Array,
  payload: VaultPayload,
  slots: KeySlot[],
  updatedAt = Date.now(),
  slotsUpdatedAt?: number,
): Promise<EncryptedVaultEnvelope> {
  assertValidDek(dek);
  if (!Array.isArray(slots)) {
    throw new Error('Vault key slots must be an array');
  }
  const hasPasswordSlot = slots.some((s) => s.type === 'argon2id-password');
  if (!hasPasswordSlot) {
    throw new Error('Vault must retain at least one argon2id-password slot');
  }

  // Fresh 96-bit CSPRNG nonce on EVERY save
  const payloadNonce = randomBytes(12);
  const serialized = utf8ToBytes(JSON.stringify(payload));
  let ciphertext: Uint8Array<ArrayBuffer>;
  try {
    ciphertext = await aesGcmEncrypt(dek, serialized, payloadNonce);
  } finally {
    wipeBytes(serialized);
  }

  return {
    version: BRAND.vaultSchemaVersion,
    slots: structuredClone(slots),
    ...(slotsUpdatedAt !== undefined ? { slotsUpdatedAt } : {}),
    payloadNonceHex: bytesToHex(payloadNonce),
    ciphertextBase64: bytesToBase64(ciphertext),
    updatedAt,
  };
}

export async function decryptVaultPayload(
  dek: Uint8Array,
  envelope: EncryptedVaultEnvelope,
): Promise<VaultPayload> {
  assertValidDek(dek);
  if (!envelope || typeof envelope !== 'object') {
    throw new VaultCorruptedError('Vault envelope is missing or malformed');
  }
  if (envelope.version !== 2) {
    throw new VaultCorruptedError(`Unsupported vault version: ${String(envelope.version)}`);
  }
  if (typeof envelope.payloadNonceHex !== 'string' || typeof envelope.ciphertextBase64 !== 'string') {
    throw new VaultCorruptedError('Vault envelope is missing payload nonce or ciphertext');
  }

  let nonce: Uint8Array<ArrayBuffer>;
  let ciphertext: Uint8Array<ArrayBuffer>;
  try {
    nonce = hexToBytes(envelope.payloadNonceHex);
    ciphertext = base64ToBytes(envelope.ciphertextBase64);
  } catch {
    throw new VaultCorruptedError('Vault envelope contains malformed nonce or ciphertext encoding');
  }
  if (nonce.byteLength !== 12) {
    throw new VaultCorruptedError('Invalid payload nonce length');
  }

  let plaintext: Uint8Array<ArrayBuffer>;
  try {
    plaintext = await aesGcmDecrypt(dek, ciphertext, nonce);
  } catch {
    throw new VaultCorruptedError('Failed to decrypt vault payload (corrupted ciphertext or mismatched key)');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(bytesToUtf8(plaintext));
  } catch {
    throw new VaultCorruptedError('Decrypted vault payload is not valid JSON');
  } finally {
    wipeBytes(plaintext);
  }
  return assertValidPayload(parsed);
}

export async function createVaultEnvelope(
  payload: VaultPayload,
  password: string,
  params: Argon2idParams = KDF_PROFILES.standard,
): Promise<{ envelope: EncryptedVaultEnvelope; dek: Uint8Array<ArrayBuffer> }> {
  const now = Date.now();
  const dek = randomBytes(32);
  try {
    const passwordSlot = await createPasswordSlot(dek, password, params);
    const envelope = await encryptVaultPayload(dek, payload, [passwordSlot], now, now);
    return { envelope, dek };
  } catch (err) {
    wipeBytes(dek);
    throw err;
  }
}

export async function unlockEnvelopeWithPassword(
  envelope: EncryptedVaultEnvelope,
  password: string,
): Promise<{ payload: VaultPayload; dek: Uint8Array<ArrayBuffer>; slotId: string }> {
  if (typeof password !== 'string') {
    throw new TypeError('Master password must be a string');
  }
  if (!envelope || typeof envelope !== 'object') {
    throw new VaultCorruptedError('Vault envelope is missing or malformed');
  }
  if (envelope.version !== 2) {
    throw new VaultCorruptedError(`Unsupported vault version: ${String(envelope.version)}`);
  }
  if (!Array.isArray(envelope.slots)) {
    throw new VaultCorruptedError('Vault envelope is missing key slots');
  }

  const passwordSlots = envelope.slots.filter(
    (s): s is Extract<KeySlot, { type: 'argon2id-password' }> =>
      Boolean(s) && typeof s === 'object' && s.type === 'argon2id-password',
  );
  if (passwordSlots.length === 0) {
    throw new VaultCorruptedError('No password key slot found in vault');
  }

  let sawUnwrapFailure = false;
  let sawMalformedSlot = false;

  for (const slot of passwordSlots) {
    let salt: Uint8Array<ArrayBuffer>;
    let wrappedDek: Uint8Array<ArrayBuffer>;
    let slotNonce: Uint8Array<ArrayBuffer>;
    try {
      if (
        !slot.kdfParams ||
        typeof slot.kdfParams.saltHex !== 'string' ||
        typeof slot.wrappedDekHex !== 'string' ||
        typeof slot.nonceHex !== 'string' ||
        !isValidArgon2Params(slot.kdfParams)
      ) {
        sawMalformedSlot = true;
        continue;
      }
      salt = hexToBytes(slot.kdfParams.saltHex);
      wrappedDek = hexToBytes(slot.wrappedDekHex);
      slotNonce = hexToBytes(slot.nonceHex);
      if (
        salt.byteLength < 8 ||
        salt.byteLength > 64 ||
        slotNonce.byteLength !== 12 ||
        wrappedDek.byteLength < 17
      ) {
        sawMalformedSlot = true;
        continue;
      }
    } catch {
      sawMalformedSlot = true;
      continue;
    }

    const kek = await deriveArgon2id(
      password,
      salt,
      { m: slot.kdfParams.m, t: slot.kdfParams.t, p: slot.kdfParams.p },
      32,
    );
    let dek: Uint8Array<ArrayBuffer> | null = null;
    try {
      try {
        dek = await aesGcmDecrypt(kek, wrappedDek, slotNonce);
      } catch {
        sawUnwrapFailure = true;
        continue;
      }

      if (dek.byteLength !== 32) {
        throw new VaultCorruptedError('Unwrapped DEK has invalid length');
      }

      const payload = await decryptVaultPayload(dek, envelope);
      return { payload, dek, slotId: slot.slotId };
    } catch (err) {
      if (dek) wipeBytes(dek);
      throw err;
    } finally {
      wipeBytes(kek);
    }
  }

  if (sawUnwrapFailure) {
    throw new VaultWrongPasswordError('Invalid master password');
  }
  if (sawMalformedSlot) {
    throw new VaultCorruptedError('Password key slot is corrupted or malformed');
  }
  throw new VaultWrongPasswordError('Invalid master password');
}

export async function unlockEnvelopeWithPrf(
  envelope: EncryptedVaultEnvelope,
  credentialIdBase64Url: string,
  prfOutput: Uint8Array,
): Promise<{ payload: VaultPayload; dek: Uint8Array<ArrayBuffer>; slotId: string }> {
  if (!envelope || typeof envelope !== 'object') {
    throw new VaultCorruptedError('Vault envelope is missing or malformed');
  }
  if (envelope.version !== 2) {
    throw new VaultCorruptedError(`Unsupported vault version: ${String(envelope.version)}`);
  }
  if (!Array.isArray(envelope.slots)) {
    throw new VaultCorruptedError('Vault envelope is missing key slots');
  }

  const slot = envelope.slots.find(
    (s): s is Extract<KeySlot, { type: 'webauthn-prf' }> =>
      Boolean(s) &&
      typeof s === 'object' &&
      s.type === 'webauthn-prf' &&
      s.credentialIdBase64Url === credentialIdBase64Url,
  );
  if (!slot) {
    throw new Error('Matching WebAuthn PRF slot not found');
  }

  let prfSalt: Uint8Array<ArrayBuffer>;
  let wrappedDek: Uint8Array<ArrayBuffer>;
  let slotNonce: Uint8Array<ArrayBuffer>;
  try {
    if (
      typeof slot.prfSaltHex !== 'string' ||
      typeof slot.wrappedDekHex !== 'string' ||
      typeof slot.nonceHex !== 'string' ||
      typeof slot.hkdfInfo !== 'string' ||
      slot.hkdfInfo.length === 0
    ) {
      throw new VaultCorruptedError('WebAuthn PRF key slot is corrupted or malformed');
    }
    prfSalt = hexToBytes(slot.prfSaltHex);
    wrappedDek = hexToBytes(slot.wrappedDekHex);
    slotNonce = hexToBytes(slot.nonceHex);
    if (prfSalt.byteLength === 0 || slotNonce.byteLength !== 12 || wrappedDek.byteLength < 17) {
      throw new VaultCorruptedError('WebAuthn PRF key slot has invalid field lengths');
    }
  } catch (err) {
    if (err instanceof VaultCorruptedError) throw err;
    throw new VaultCorruptedError('WebAuthn PRF key slot is corrupted or malformed');
  }

  const kek = await deriveWebAuthnKek(prfOutput, prfSalt, slot.hkdfInfo);
  let dek: Uint8Array<ArrayBuffer> | null = null;
  try {
    try {
      dek = await aesGcmDecrypt(kek, wrappedDek, slotNonce);
    } catch {
      throw new VaultWrongPasswordError('WebAuthn PRF key unwrap failed');
    }
    if (dek.byteLength !== 32) {
      throw new VaultCorruptedError('Unwrapped DEK has invalid length');
    }
    const payload = await decryptVaultPayload(dek, envelope);
    return { payload, dek, slotId: slot.slotId };
  } catch (err) {
    if (dek) wipeBytes(dek);
    throw err;
  } finally {
    wipeBytes(kek);
  }
}

export async function replacePasswordSlot(
  envelope: EncryptedVaultEnvelope,
  dek: Uint8Array,
  newPassword: string,
  params: Argon2idParams = KDF_PROFILES.standard,
): Promise<EncryptedVaultEnvelope> {
  assertValidDek(dek);
  const payload = await decryptVaultPayload(dek, envelope);
  const nonPasswordSlots = envelope.slots.filter((s) => s.type !== 'argon2id-password');
  const newPasswordSlot = await createPasswordSlot(dek, newPassword, params);
  const now = Date.now();
  return encryptVaultPayload(dek, payload, [newPasswordSlot, ...nonPasswordSlots], now, now);
}

export async function addWebAuthnPrfSlot(
  envelope: EncryptedVaultEnvelope,
  dek: Uint8Array,
  credentialIdBase64Url: string,
  prfOutput: Uint8Array,
  prfSalt: Uint8Array,
): Promise<EncryptedVaultEnvelope> {
  assertValidDek(dek);
  const payload = await decryptVaultPayload(dek, envelope);
  const newSlot = await createWebAuthnPrfSlot(dek, credentialIdBase64Url, prfOutput, prfSalt);
  const filtered = envelope.slots.filter(
    (s) => !(s.type === 'webauthn-prf' && s.credentialIdBase64Url === credentialIdBase64Url),
  );
  const now = Date.now();
  return encryptVaultPayload(dek, payload, [...filtered, newSlot], now, now);
}

export async function removeKeySlot(
  envelope: EncryptedVaultEnvelope,
  dek: Uint8Array,
  slotId: string,
): Promise<EncryptedVaultEnvelope> {
  assertValidDek(dek);
  if (!envelope || !Array.isArray(envelope.slots)) {
    throw new VaultCorruptedError('Vault envelope is missing key slots');
  }
  const target = envelope.slots.find((s) => s.slotId === slotId);
  if (!target) {
    throw new Error(`Key slot ${slotId} not found`);
  }
  const remaining = envelope.slots.filter((s) => s.slotId !== slotId);
  const remainingPasswordSlots = remaining.filter((s) => s.type === 'argon2id-password');
  if (remainingPasswordSlots.length === 0) {
    throw new Error('Cannot remove the last argon2id-password slot');
  }
  const payload = await decryptVaultPayload(dek, envelope);
  const now = Date.now();
  return encryptVaultPayload(dek, payload, remaining, now, now);
}

export async function verifyEnvelopeIntegrity(
  envelope: EncryptedVaultEnvelope,
  dek: Uint8Array,
): Promise<{
  valid: boolean;
  entryCount: number;
  spaceCount: number;
  slotCount: number;
  payloadBytes: number;
  error?: string;
}> {
  const slotCount = Array.isArray(envelope?.slots) ? envelope.slots.length : 0;
  try {
    const payload = await decryptVaultPayload(dek, envelope);
    const encoded = utf8ToBytes(JSON.stringify(payload));
    const payloadBytes = encoded.byteLength;
    wipeBytes(encoded);
    return {
      valid: true,
      entryCount: payload.entries.filter((e) => !e.deletedAt).length,
      spaceCount: payload.spaces.filter((s) => !s.deletedAt).length,
      slotCount,
      payloadBytes,
    };
  } catch (err) {
    return {
      valid: false,
      entryCount: 0,
      spaceCount: 0,
      slotCount,
      payloadBytes: 0,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

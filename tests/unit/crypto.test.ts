import { describe, expect, it, vi } from 'vitest';
import {
  base32ToBytes,
  bytesToBase32,
  isValidBase32,
  normalizeBase32,
} from '../../src/core/crypto/base32';
import { randomBytes } from '../../src/core/crypto/bytes';
import {
  VaultCorruptedError,
  VaultWrongPasswordError,
  addWebAuthnPrfSlot,
  createVaultEnvelope,
  decryptVaultPayload,
  encryptVaultPayload,
  removeKeySlot,
  replacePasswordSlot,
  unlockEnvelopeWithPassword,
  unlockEnvelopeWithPrf,
  verifyEnvelopeIntegrity,
} from '../../src/core/crypto/envelope';
import {
  KDF_PROFILES,
  deriveArgon2id,
  deriveScrypt,
  terminateKdfWorker,
} from '../../src/core/crypto/kdf';
import { parseOtpAuthUri, serializeOtpAuthUri } from '../../src/core/otp/uri';
import type { VaultPayload } from '../../src/core/types';

describe('Base32 normalization and encoding', () => {
  it('normalizes whitespace, dashes, padding, and lowercase', () => {
    expect(normalizeBase32('gezd-gnbv gy3t qojq====')).toBe('GEZDGNBVGY3TQOJQ');
    expect(isValidBase32('gezd gnbv')).toBe(true);
    expect(isValidBase32('invalid!@#')).toBe(false);
  });

  it('round-trips arbitrary byte buffers', () => {
    const input = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45]);
    const encoded = bytesToBase32(input);
    const decoded = base32ToBytes(encoded);
    expect(Array.from(decoded)).toEqual(Array.from(input));
  });
});

describe('otpauth:// URI parser & serializer', () => {
  it('parses Cyrillic & URL-encoded labels and prefers query issuer', () => {
    const uri =
      'otpauth://totp/OldLabel%3A%D0%90%D0%BB%D0%B5%D0%BA%D1%81%40company.ru?secret=jbsw%20y3dp%20ehpk%203pxp&issuer=GitHub%20Enterprise&algorithm=SHA256&digits=8&period=60';
    const parsed = parseOtpAuthUri(uri);
    expect(parsed.issuer).toBe('GitHub Enterprise');
    expect(parsed.accountName).toBe('Алекс@company.ru');
    expect(parsed.secretBase32).toBe('JBSWY3DPEHPK3PXP');
    expect(parsed.algorithm).toBe('SHA256');
    expect(parsed.digits).toBe(8);
    expect(parsed.period).toBe(60);
    expect(parsed.kind).toBe('totp');
  });

  it('parses HOTP and Steam URIs and round-trips cleanly', () => {
    const steam = parseOtpAuthUri(
      'otpauth://totp/Steam:gamer42?secret=JBSWY3DPEHPK3PXP&encoder=steam',
    );
    expect(steam.kind).toBe('steam');
    expect(steam.digits).toBe(5);

    const hotp = parseOtpAuthUri(
      'otpauth://hotp/Yubico:admin?secret=JBSWY3DPEHPK3PXP&counter=7&digits=6',
    );
    expect(hotp.kind).toBe('hotp');
    expect(hotp.counter).toBe(7);

    const serialized = serializeOtpAuthUri(hotp);
    const reparsed = parseOtpAuthUri(serialized);
    expect(reparsed).toEqual(hotp);
  });
});

describe('EncryptedVaultEnvelope v2', () => {
  const samplePayload: VaultPayload = {
    spaces: [
      {
        id: 'space-personal',
        label: 'Личный',
        colorTag: '#10b981',
        updatedAt: 1735689600000,
      },
    ],
    entries: [
      {
        id: 'entry-1',
        spaceId: 'space-personal',
        issuer: 'GitHub',
        accountName: 'alex@example.com',
        secretBase32: 'JBSWY3DPEHPK3PXP',
        kind: 'totp',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        allowedDomains: ['github.com'],
        tags: ['dev'],
        favorite: true,
        createdAt: 1735689600000,
        updatedAt: 1735689600000,
      },
    ],
  };

  it('encrypts, unlocks with password, generates unique nonce on every save, and rejects tampering', async () => {
    const { envelope, dek } = await createVaultEnvelope(
      samplePayload,
      'correct-horse-battery-staple',
      KDF_PROFILES['owasp-min'],
    );
    expect(envelope.version).toBe(2);
    expect(envelope.payloadNonceHex).toHaveLength(24);

    const unlocked = await unlockEnvelopeWithPassword(envelope, 'correct-horse-battery-staple');
    expect(unlocked.payload).toEqual(samplePayload);

    await expect(unlockEnvelopeWithPassword(envelope, 'wrong-password')).rejects.toThrow();

    // Every re-encryption must generate a distinct 96-bit payload nonce
    const reencrypted = await encryptVaultPayload(dek, samplePayload, envelope.slots);
    expect(reencrypted.payloadNonceHex).not.toBe(envelope.payloadNonceHex);

    // Tampered ciphertext must fail AES-GCM authentication
    const tampered = {
      ...reencrypted,
      ciphertextBase64:
        reencrypted.ciphertextBase64.slice(0, -4) +
        (reencrypted.ciphertextBase64.endsWith('AAAA') ? 'BBBB' : 'AAAA'),
    };
    await expect(decryptVaultPayload(dek, tampered)).rejects.toThrow();

    const integrity = await verifyEnvelopeIntegrity(reencrypted, dek);
    expect(integrity.valid).toBe(true);
    expect(integrity.entryCount).toBe(1);
    expect(integrity.spaceCount).toBe(1);
  });

  it('supports adding WebAuthn PRF slot, password rotation, and protects last password slot', async () => {
    const { envelope, dek } = await createVaultEnvelope(
      samplePayload,
      'initial-pass',
      KDF_PROFILES['owasp-min'],
    );

    const prfSalt = randomBytes(32);
    const prfOutput = randomBytes(32);
    const withPrf = await addWebAuthnPrfSlot(envelope, dek, 'cred-abc-123', prfOutput, prfSalt);
    expect(withPrf.slots).toHaveLength(2);

    const unlockedViaPrf = await unlockEnvelopeWithPrf(withPrf, 'cred-abc-123', prfOutput);
    expect(unlockedViaPrf.payload).toEqual(samplePayload);

    // Password slot cannot be deleted even when WebAuthn PRF exists
    const passwordSlot = withPrf.slots.find((s) => s.type === 'argon2id-password')!;
    await expect(removeKeySlot(withPrf, dek, passwordSlot.slotId)).rejects.toThrow(
      /last argon2id-password/i,
    );

    // Removing PRF slot succeeds while keeping password slot
    const prfSlot = withPrf.slots.find((s) => s.type === 'webauthn-prf')!;
    const afterRemove = await removeKeySlot(withPrf, dek, prfSlot.slotId);
    expect(afterRemove.slots).toHaveLength(1);

    // Rotating master password invalidates old password and preserves payload
    const rotated = await replacePasswordSlot(
      withPrf,
      dek,
      'new-stronger-pass',
      KDF_PROFILES['owasp-min'],
    );
    await expect(unlockEnvelopeWithPassword(rotated, 'initial-pass')).rejects.toThrow();
    const unlockedNew = await unlockEnvelopeWithPassword(rotated, 'new-stronger-pass');
    expect(unlockedNew.payload).toEqual(samplePayload);
  });

  it('distinguishes VaultWrongPasswordError from VaultCorruptedError and sets slotsUpdatedAt', async () => {
    const { envelope, dek } = await createVaultEnvelope(
      samplePayload,
      'master-secret',
      KDF_PROFILES['owasp-min'],
    );
    expect(typeof envelope.slotsUpdatedAt).toBe('number');

    await expect(unlockEnvelopeWithPassword(envelope, 'wrong-secret')).rejects.toBeInstanceOf(
      VaultWrongPasswordError,
    );

    const tamperedPayload = {
      ...envelope,
      ciphertextBase64:
        envelope.ciphertextBase64.slice(0, -4) +
        (envelope.ciphertextBase64.endsWith('AAAA') ? 'BBBB' : 'AAAA'),
    };
    await expect(
      unlockEnvelopeWithPassword(tamperedPayload, 'master-secret'),
    ).rejects.toBeInstanceOf(VaultCorruptedError);

    const wrongVersion = {
      ...envelope,
      version: 99 as unknown as 2,
    };
    await expect(
      unlockEnvelopeWithPassword(wrongVersion, 'master-secret'),
    ).rejects.toBeInstanceOf(VaultCorruptedError);

    const prfSalt = randomBytes(32);
    const prfOutput = randomBytes(32);
    const withPrf = await addWebAuthnPrfSlot(envelope, dek, 'cred-slots-ts', prfOutput, prfSalt);
    expect(typeof withPrf.slotsUpdatedAt).toBe('number');
    expect(withPrf.slotsUpdatedAt!).toBeGreaterThanOrEqual(envelope.slotsUpdatedAt!);

    const rotated = await replacePasswordSlot(
      withPrf,
      dek,
      'rotated-secret',
      KDF_PROFILES['owasp-min'],
    );
    expect(typeof rotated.slotsUpdatedAt).toBe('number');

    const prfSlot = rotated.slots.find((s) => s.type === 'webauthn-prf')!;
    const removed = await removeKeySlot(rotated, dek, prfSlot.slotId);
    expect(typeof removed.slotsUpdatedAt).toBe('number');
  });

  it('rejects cleanly when KDF worker postMessage throws or messageerror fires', async () => {
    const originalWorker = (globalThis as { Worker?: unknown }).Worker;
    let shouldThrowOnPost = true;
    const listeners = new Map<string, Array<(ev: unknown) => void>>();

    class MockWorker {
      addEventListener(type: string, fn: (ev: unknown) => void) {
        const list = listeners.get(type) ?? [];
        list.push(fn);
        listeners.set(type, list);
      }
      postMessage() {
        if (shouldThrowOnPost) {
          throw new Error('DataCloneError: mock clone failure');
        }
        queueMicrotask(() => {
          for (const fn of listeners.get('messageerror') ?? []) {
            fn(new Event('messageerror'));
          }
        });
      }
    }

    (globalThis as { Worker?: unknown }).Worker = MockWorker;
    try {
      await expect(
        deriveArgon2id('pass', new Uint8Array(16), KDF_PROFILES['owasp-min']),
      ).rejects.toThrow(/DataCloneError/i);

      shouldThrowOnPost = false;
      await expect(
        deriveArgon2id('pass', new Uint8Array(16), KDF_PROFILES['owasp-min']),
      ).rejects.toThrow(/deserialization failed/i);
    } finally {
      terminateKdfWorker();
      if (originalWorker === undefined) {
        delete (globalThis as { Worker?: unknown }).Worker;
      } else {
        (globalThis as { Worker?: unknown }).Worker = originalWorker;
      }
    }
  });

  it('rejects out-of-bounds KDF params, malformed PRF nonces, and cleans up idle KDF worker', async () => {
    const { envelope, dek } = await createVaultEnvelope(
      samplePayload,
      'bounded-pass',
      KDF_PROFILES['owasp-min'],
    );

    // Maliciously huge Argon2id memory parameter in slot must be rejected cleanly
    const dosEnvelope = structuredClone(envelope);
    const pwSlot = dosEnvelope.slots[0]!;
    if (pwSlot.type === 'argon2id-password') {
      pwSlot.kdfParams.m = 99_999_999;
    }
    await expect(unlockEnvelopeWithPassword(dosEnvelope, 'bounded-pass')).rejects.toBeInstanceOf(
      VaultCorruptedError,
    );

    // Invalid PRF slot nonce length must throw VaultCorruptedError
    const prfSalt = randomBytes(32);
    const prfOutput = randomBytes(32);
    const withPrf = await addWebAuthnPrfSlot(envelope, dek, 'cred-bad-nonce', prfOutput, prfSalt);
    const prfSlot = withPrf.slots.find((s) => s.type === 'webauthn-prf')!;
    if (prfSlot.type === 'webauthn-prf') {
      prfSlot.nonceHex = 'abcd';
    }
    await expect(unlockEnvelopeWithPrf(withPrf, 'cred-bad-nonce', prfOutput)).rejects.toBeInstanceOf(
      VaultCorruptedError,
    );

    // Direct KDF input validation
    await expect(
      deriveArgon2id('pass', new Uint8Array(0), KDF_PROFILES['owasp-min']),
    ).rejects.toThrow(/salt/i);
    await expect(
      deriveScrypt('pass', new Uint8Array(16), { N: 12, r: 8, p: 1 }),
    ).rejects.toThrow(/scrypt/i);

    // Idle worker termination after timeout
    vi.useFakeTimers();
    const originalWorker = (globalThis as { Worker?: unknown }).Worker;
    let terminated = false;
    const listeners = new Map<string, Array<(ev: unknown) => void>>();
    class IdleMockWorker {
      addEventListener(type: string, fn: (ev: unknown) => void) {
        const list = listeners.get(type) ?? [];
        list.push(fn);
        listeners.set(type, list);
      }
      postMessage(req: { id: number }) {
        queueMicrotask(() => {
          for (const fn of listeners.get('message') ?? []) {
            fn({ data: { id: req.id, ok: true, key: new Uint8Array(32).fill(7) } });
          }
        });
      }
      terminate() {
        terminated = true;
      }
    }
    (globalThis as { Worker?: unknown }).Worker = IdleMockWorker;
    try {
      const derived = await deriveArgon2id('pass', new Uint8Array(16), KDF_PROFILES['owasp-min']);
      expect(derived).toHaveLength(32);
      expect(terminated).toBe(false);
      await vi.advanceTimersByTimeAsync(31_000);
      expect(terminated).toBe(true);
    } finally {
      terminateKdfWorker();
      vi.useRealTimers();
      if (originalWorker === undefined) {
        delete (globalThis as { Worker?: unknown }).Worker;
      } else {
        (globalThis as { Worker?: unknown }).Worker = originalWorker;
      }
    }
  });
});

import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { describe, expect, it } from 'vitest';
import {
  bytesToBase64,
  bytesToHex,
  randomBytes,
  toArrayBuffer,
  utf8ToBytes,
} from '../../src/core/crypto/bytes';
import { createVaultEnvelope } from '../../src/core/crypto/envelope';
import { KDF_PROFILES, deriveArgon2id, deriveScrypt } from '../../src/core/crypto/kdf';
import { importAegisJson } from '../../src/core/importers/aegis';
import { importEnteAuth } from '../../src/core/importers/ente';
import {
  detectImportFormat,
  importFromContent,
  requiresDecryptionPassword,
} from '../../src/core/importers/index';
import { parseOtpAuthUri } from '../../src/core/otp/uri';
import {
  GoogleMigrationBatchAssembler,
  encodeGoogleMigrationUri,
  parseGoogleMigrationUri,
} from '../../src/core/importers/googleMigration';
import {
  importBitwardenJson,
  importProtonAuthenticatorJson,
} from '../../src/core/importers/protonBitwarden';
import { importTwoFasJson } from '../../src/core/importers/twofas';
import { applyDeduplicatedImport, previewDeduplication } from '../../src/core/otp/deduplicator';
import type { OtpEntry, OtpEntryDraft } from '../../src/core/types';

describe('Google Authenticator otpauth-migration:// decoder & batch assembler', () => {
  const sampleDrafts: OtpEntryDraft[] = [
    {
      issuer: 'GitHub',
      accountName: 'alex@github.com',
      secretBase32: 'JBSWY3DPEHPK3PXP',
      kind: 'totp',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    },
    {
      issuer: 'Cloudflare',
      accountName: 'ops@company.dev',
      secretBase32: 'GEZDGNBVGY3TQOJQ',
      kind: 'totp',
      algorithm: 'SHA256',
      digits: 8,
      period: 30,
    },
    {
      issuer: 'HardwareBox',
      accountName: 'root',
      secretBase32: 'MFRGGZDFMZTWQ2LK',
      kind: 'hotp',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
      counter: 12,
    },
  ];

  it('decodes a single Google Authenticator migration QR URI', () => {
    const uri = encodeGoogleMigrationUri({
      entries: sampleDrafts,
      version: 1,
      batchSize: 1,
      batchIndex: 0,
      batchId: 424242,
    });
    const decoded = parseGoogleMigrationUri(uri);
    expect(decoded.batchId).toBe(424242);
    expect(decoded.batchSize).toBe(1);
    expect(decoded.entries).toHaveLength(3);
    expect(decoded.entries[0]?.issuer).toBe('GitHub');
    expect(decoded.entries[1]?.digits).toBe(8);
    expect(decoded.entries[1]?.algorithm).toBe('SHA256');
    expect(decoded.entries[2]?.kind).toBe('hotp');
    expect(decoded.entries[2]?.counter).toBe(12);
  });

  it('assembles a 3-part migration batch by batch_id and deduplicates re-imports', () => {
    const uri1 = encodeGoogleMigrationUri({
      entries: [sampleDrafts[0]!],
      version: 1,
      batchSize: 3,
      batchIndex: 0,
      batchId: 998877,
    });
    const uri2 = encodeGoogleMigrationUri({
      entries: [sampleDrafts[1]!],
      version: 1,
      batchSize: 3,
      batchIndex: 1,
      batchId: 998877,
    });
    const uri3 = encodeGoogleMigrationUri({
      entries: [sampleDrafts[2]!],
      version: 1,
      batchSize: 3,
      batchIndex: 2,
      batchId: 998877,
    });

    const assembler = new GoogleMigrationBatchAssembler();
    const s1 = assembler.addUri(uri1);
    expect(s1.isComplete).toBe(false);
    expect(s1.scannedCount).toBe(1);
    expect(s1.batchSize).toBe(3);

    // Re-scanning index 0 should not inflate scannedCount
    const s1Repeat = assembler.addUri(uri1);
    expect(s1Repeat.scannedCount).toBe(1);

    assembler.addUri(uri2);
    const s3 = assembler.addUri(uri3);
    expect(s3.isComplete).toBe(true);
    expect(s3.scannedCount).toBe(3);
    expect(s3.batchSize).toBe(3);

    const assembled = assembler.getAllEntries();
    expect(assembled).toHaveLength(3);

    // Smart deduplication: GitHub secret already in vault with generic issuer
    const existing: OtpEntry[] = [
      {
        id: 'existing-1',
        spaceId: 'space-1',
        issuer: 'Unknown Service',
        accountName: 'alex@github.com',
        secretBase32: 'jbsw y3dp-ehpk 3pxp====',
        kind: 'totp',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        allowedDomains: [],
        tags: [],
        favorite: false,
        createdAt: 1000,
        updatedAt: 1000,
      },
    ];

    const preview = previewDeduplication(existing, assembled);
    expect(preview.duplicateCount).toBe(1);
    expect(preview.newCount).toBe(2);
    expect(preview.enrichableCount).toBe(1);

    const applied = applyDeduplicatedImport(existing, preview.items, {
      targetSpaceId: 'space-1',
      enrichExisting: true,
      now: 2000,
    });
    expect(applied.addedCount).toBe(2);
    expect(applied.enrichedCount).toBe(1);
    expect(applied.entries).toHaveLength(3);
    expect(applied.entries[0]?.issuer).toBe('GitHub');
  });
});

describe('Aegis, 2FAS, Ente, Proton & Bitwarden importers', () => {
  it('imports plaintext and encrypted Aegis JSON exports', async () => {
    const dbObj = {
      version: 2,
      entries: [
        {
          type: 'totp',
          name: 'alice@example.com',
          issuer: 'GitLab',
          info: { secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA1', digits: 6, period: 30 },
          favorite: true,
          groups: ['work'],
        },
      ],
    };

    const plainJson = JSON.stringify({ version: 1, header: { slots: null, params: null }, db: dbObj });
    const plainEntries = await importAegisJson(plainJson);
    expect(plainEntries).toHaveLength(1);
    expect(plainEntries[0]?.issuer).toBe('GitLab');
    expect(plainEntries[0]?.favorite).toBe(true);

    // Construct encrypted Aegis export (scrypt + AES-256-GCM)
    const password = 'aegis-test-password';
    const salt = randomBytes(32);
    const masterKey = randomBytes(32);
    const slotNonce = randomBytes(12);
    const dbNonce = randomBytes(12);
    const kek = await deriveScrypt(password, salt, { N: 1024, r: 8, p: 1, dkLen: 32 });

    const kekCrypto = await globalThis.crypto.subtle.importKey(
      'raw',
      toArrayBuffer(kek),
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    );
    const wrappedFull = new Uint8Array(
      await globalThis.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: toArrayBuffer(slotNonce), tagLength: 128 },
        kekCrypto,
        toArrayBuffer(masterKey),
      ),
    );
    const wrappedKey = wrappedFull.subarray(0, wrappedFull.length - 16);
    const slotTag = wrappedFull.subarray(wrappedFull.length - 16);

    const masterCrypto = await globalThis.crypto.subtle.importKey(
      'raw',
      toArrayBuffer(masterKey),
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    );
    const dbFull = new Uint8Array(
      await globalThis.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: toArrayBuffer(dbNonce), tagLength: 128 },
        masterCrypto,
        toArrayBuffer(utf8ToBytes(JSON.stringify(dbObj))),
      ),
    );
    const dbCipher = dbFull.subarray(0, dbFull.length - 16);
    const dbTag = dbFull.subarray(dbFull.length - 16);

    const encryptedAegis = JSON.stringify({
      version: 1,
      header: {
        slots: [
          {
            type: 1,
            uuid: 'slot-1',
            key: bytesToHex(wrappedKey),
            key_params: { nonce: bytesToHex(slotNonce), tag: bytesToHex(slotTag) },
            n: 1024,
            r: 8,
            p: 1,
            salt: bytesToHex(salt),
          },
        ],
        params: { nonce: bytesToHex(dbNonce), tag: bytesToHex(dbTag) },
      },
      db: bytesToBase64(dbCipher),
    });

    const decryptedEntries = await importAegisJson(encryptedAegis, password);
    expect(decryptedEntries).toHaveLength(1);
    expect(decryptedEntries[0]?.secretBase32).toBe('JBSWY3DPEHPK3PXP');
  });

  it('imports plaintext and encrypted .2fas exports', async () => {
    const services = [
      {
        name: 'Cloudflare',
        secret: 'GEZDGNBVGY3TQOJQ',
        otp: {
          account: 'admin@cf.dev',
          issuer: 'Cloudflare',
          digits: 6,
          period: 30,
          algorithm: 'SHA1',
          tokenType: 'TOTP',
        },
      },
    ];

    const plainEntries = await importTwoFasJson(JSON.stringify({ services }));
    expect(plainEntries).toHaveLength(1);
    expect(plainEntries[0]?.accountName).toBe('admin@cf.dev');

    // Construct encrypted .2fas (PBKDF2 10,000 + AES-256-GCM)
    const password = '2fas-password';
    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const km = await globalThis.crypto.subtle.importKey(
      'raw',
      toArrayBuffer(utf8ToBytes(password)),
      'PBKDF2',
      false,
      ['deriveKey'],
    );
    const aesKey = await globalThis.crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: toArrayBuffer(salt), iterations: 10_000, hash: 'SHA-256' },
      km,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    );
    const cipher = new Uint8Array(
      await globalThis.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: toArrayBuffer(iv), tagLength: 128 },
        aesKey,
        toArrayBuffer(utf8ToBytes(JSON.stringify(services))),
      ),
    );
    const encrypted2fas = JSON.stringify({
      servicesEncrypted: `${bytesToBase64(cipher)}:${bytesToBase64(salt)}:${bytesToBase64(iv)}`,
    });

    const decrypted = await importTwoFasJson(encrypted2fas, password);
    expect(decrypted).toHaveLength(1);
    expect(decrypted[0]?.issuer).toBe('Cloudflare');
  });

  it('imports plaintext and XChaCha20-Poly1305 encrypted Ente Auth exports', async () => {
    const plainList = 'otpauth://totp/Ente:user@ente.io?secret=JBSWY3DPEHPK3PXP&issuer=Ente';
    const plain = await importEnteAuth(plainList);
    expect(plain).toHaveLength(1);
    expect(plain[0]?.issuer).toBe('Ente');

    const password = 'ente-secret-passphrase';
    const salt = randomBytes(16);
    const nonce = randomBytes(24);
    const key = await deriveArgon2id(password, salt, { m: 19456, t: 2, p: 1 }, 32);
    const ciphertext = xchacha20poly1305(key, nonce).encrypt(utf8ToBytes(plainList));

    const encryptedEnte = JSON.stringify({
      version: 1,
      kdfParams: { memLimit: 19456 * 1024, opsLimit: 2, salt: bytesToBase64(salt) },
      encryptedData: bytesToBase64(ciphertext),
      encryptionNonce: bytesToBase64(nonce),
    });

    const decrypted = await importEnteAuth(encryptedEnte, password);
    expect(decrypted).toHaveLength(1);
    expect(decrypted[0]?.accountName).toBe('user@ente.io');
  });

  it('imports Proton Authenticator and Bitwarden JSON exports with domain mapping', () => {
    const protonJson = JSON.stringify({
      version: 1,
      entries: [
        {
          content: {
            uri: 'otpauth://totp/Proton:me@proton.me?secret=JBSWY3DPEHPK3PXP&issuer=Proton',
          },
        },
      ],
    });
    const proton = importProtonAuthenticatorJson(protonJson);
    expect(proton).toHaveLength(1);
    expect(proton[0]?.issuer).toBe('Proton');

    const bitwardenJson = JSON.stringify({
      encrypted: false,
      items: [
        {
          name: 'Linear App',
          type: 1,
          login: {
            username: 'alex@linear.app',
            totp: 'JBSWY3DPEHPK3PXP',
            uris: [{ uri: 'https://linear.app/login' }],
          },
        },
      ],
    });
    const bw = importBitwardenJson(bitwardenJson);
    expect(bw).toHaveLength(1);
    expect(bw[0]?.allowedDomains).toContain('linear.app');
    expect(bw[0]?.accountName).toBe('alex@linear.app');
  });

  it('parses domain-prefixed, parenthesized, and dash-separated OTP labels cleanly', () => {
    const okxUri = parseOtpAuthUri('otpauth://totp/okx.com-9301773888?secret=JBSWY3DPEHPK3PXP');
    expect(okxUri.issuer).toBe('okx.com');
    expect(okxUri.accountName).toBe('9301773888');

    const githubUri = parseOtpAuthUri('otpauth://totp/GitHub%20(user@mail.com)?secret=JBSWY3DPEHPK3PXP');
    expect(githubUri.issuer).toBe('GitHub');
    expect(githubUri.accountName).toBe('user@mail.com');

    const discordUri = parseOtpAuthUri('otpauth://totp/Discord%20-%20nick?secret=JBSWY3DPEHPK3PXP');
    expect(discordUri.issuer).toBe('Discord');
    expect(discordUri.accountName).toBe('nick');

    const migrationUri = encodeGoogleMigrationUri({
      entries: [
        {
          issuer: '',
          accountName: 'okx.com-9301773888',
          secretBase32: 'JBSWY3DPEHPK3PXP',
          kind: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
        },
      ],
      version: 1,
      batchSize: 1,
      batchIndex: 0,
      batchId: 551122,
    });
    const assembler = new GoogleMigrationBatchAssembler();
    assembler.addUri(migrationUri);
    const migrated = assembler.getAllEntries();
    expect(migrated).toHaveLength(1);
    expect(migrated[0]?.issuer).toBe('okx.com');
    expect(migrated[0]?.accountName).toBe('9301773888');
  });

  it('restores unescaped + in otpauth-migration:// data parameter instead of stripping it as whitespace', () => {
    const uri = encodeGoogleMigrationUri({
      entries: [
        {
          issuer: 'PlusTest',
          accountName: 'user@plus.dev',
          // Base32 '7O7O...' encodes bytes 0xfb, 0xef... which produces '+' in Base64
          secretBase32: '7O7O7O7O7O7O7O7O',
          kind: 'totp',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
        },
      ],
      version: 1,
      batchSize: 1,
      batchIndex: 0,
      batchId: 123,
    });
    const rawPlusUri = uri.replace(/%2B/g, '+');
    expect(rawPlusUri).toContain('+');
    const decoded = parseGoogleMigrationUri(rawPlusUri);
    expect(decoded.entries).toHaveLength(1);
    expect(decoded.entries[0]?.secretBase32).toBe('7O7O7O7O7O7O7O7O');
  });

  it('normalizes hyphenated algorithms across importers and rejects MD5', async () => {
    const aegisSha256 = JSON.stringify({
      version: 1,
      header: { slots: null, params: null },
      db: {
        version: 2,
        entries: [
          {
            type: 'totp',
            name: 'u@aegis.dev',
            issuer: 'Aegis256',
            info: { secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA-256', digits: 6, period: 30 },
          },
        ],
      },
    });
    expect((await importAegisJson(aegisSha256))[0]?.algorithm).toBe('SHA256');

    const twofasSha512 = JSON.stringify({
      services: [
        {
          name: 'TwoFas512',
          secret: 'JBSWY3DPEHPK3PXP',
          otp: { account: 'u@2fas.dev', algorithm: 'HMAC-SHA512' },
        },
      ],
    });
    expect((await importTwoFasJson(twofasSha512))[0]?.algorithm).toBe('SHA512');

    const aegisMd5 = JSON.stringify({
      version: 1,
      header: { slots: null, params: null },
      db: {
        version: 2,
        entries: [
          {
            type: 'totp',
            name: 'u@md5.dev',
            info: { secret: 'JBSWY3DPEHPK3PXP', algo: 'MD5' },
          },
        ],
      },
    });
    await expect(importAegisJson(aegisMd5)).rejects.toThrow(/MD5/i);
  });

  it('reads flat Proton fields consistently and preserves URI accountName over generic c.name', () => {
    const protonJson = JSON.stringify({
      version: 1,
      entries: [
        {
          // Flat entry without `content` wrapper
          name: 'flat@proton.me',
          issuer: 'Hardware',
          secret: 'JBSWY3DPEHPK3PXP',
          type: 'hotp',
          algorithm: 'SHA-256',
          digits: 8,
          period: 60,
          counter: 9,
        },
        {
          content: {
            uri: 'otpauth://totp/GitHub:alice@work.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub',
            name: 'GitHub Entry Label',
            issuer: 'GitHub',
          },
        },
        {
          content: {
            uri: 'otpauth://totp/?secret=JBSWY3DPEHPK3PXP&issuer=Cloudflare',
            name: 'ops@cf.dev',
          },
        },
      ],
    });

    const entries = importProtonAuthenticatorJson(protonJson);
    expect(entries).toHaveLength(3);
    expect(entries[0]).toMatchObject({
      kind: 'hotp',
      algorithm: 'SHA256',
      digits: 8,
      period: 60,
      counter: 9,
    });
    expect(entries[1]?.accountName).toBe('alice@work.com');
    expect(entries[2]?.accountName).toBe('ops@cf.dev');
  });

  it('guards JSON.parse with clean errors and supports zerolatch-envelope import', async () => {
    expect(() => detectImportFormat('{not valid json')).toThrow(/could not parse JSON/i);
    await expect(importAegisJson('{broken')).rejects.toThrow(/could not parse JSON/i);
    await expect(importTwoFasJson('{broken')).rejects.toThrow(/could not parse JSON/i);

    const { envelope } = await createVaultEnvelope(
      {
        spaces: [{ id: 's1', label: 'Personal', colorTag: '#10b981', updatedAt: 1000 }],
        entries: [
          {
            id: 'e-active',
            spaceId: 's1',
            issuer: 'GitHub',
            accountName: 'active@dev.io',
            secretBase32: 'JBSWY3DPEHPK3PXP',
            kind: 'totp',
            algorithm: 'SHA256',
            digits: 6,
            period: 30,
            allowedDomains: ['github.com'],
            tags: ['dev'],
            favorite: true,
            createdAt: 1000,
            updatedAt: 1000,
          },
          {
            id: 'e-deleted',
            spaceId: 's1',
            issuer: 'Old',
            accountName: 'deleted@dev.io',
            secretBase32: 'GEZDGNBVGY3TQOJQ',
            kind: 'totp',
            algorithm: 'SHA1',
            digits: 6,
            period: 30,
            allowedDomains: [],
            tags: [],
            favorite: false,
            createdAt: 1000,
            updatedAt: 2000,
            deletedAt: 2000,
          },
        ],
      },
      'backup-pass-123',
      KDF_PROFILES['owasp-min'],
    );

    const backupJson = JSON.stringify(envelope);
    expect(detectImportFormat(backupJson)).toBe('zerolatch-envelope');
    expect(requiresDecryptionPassword(backupJson, 'zerolatch-envelope')).toBe(true);

    await expect(importFromContent(backupJson)).rejects.toThrow(/password required/i);
    await expect(importFromContent(backupJson, { password: 'wrong-password' })).rejects.toThrow(
      /invalid password/i,
    );

    const imported = await importFromContent(backupJson, { password: 'backup-pass-123' });
    expect(imported.format).toBe('zerolatch-envelope');
    expect(imported.entries).toHaveLength(1);
    expect(imported.entries[0]?.accountName).toBe('active@dev.io');
    expect(imported.entries[0]?.algorithm).toBe('SHA256');
  });

  it('enforces size bounds, filters non-web Bitwarden URI schemes, and guards malformed encrypted exports', async () => {
    const oversized = 'A'.repeat(20 * 1024 * 1024 + 1);
    expect(() => detectImportFormat(oversized)).toThrow(/too large/i);
    await expect(importFromContent(oversized)).rejects.toThrow(/too large/i);

    // Non-web schemes like androidapp:// must not enter allowedDomains
    const bwWithAppUri = JSON.stringify({
      encrypted: false,
      items: [
        {
          name: 'MobileApp',
          login: {
            username: 'u@app.io',
            totp: 'JBSWY3DPEHPK3PXP',
            uris: [{ uri: 'androidapp://com.example.mobile' }, { uri: 'https://app.example.com' }],
          },
        },
      ],
    });
    const bwEntries = importBitwardenJson(bwWithAppUri);
    expect(bwEntries[0]?.allowedDomains).toEqual(['example.com']);

    // Ente invalid nonce length
    const badEnte = JSON.stringify({
      kdfParams: { memLimit: 19456 * 1024, opsLimit: 2, salt: bytesToBase64(randomBytes(16)) },
      encryptedData: bytesToBase64(randomBytes(32)),
      encryptionNonce: bytesToBase64(randomBytes(12)),
    });
    await expect(importEnteAuth(badEnte, 'pw')).rejects.toThrow(/nonce length/i);

    // Malformed percent-encoding in Google migration URI
    expect(() => parseGoogleMigrationUri('otpauth-migration://offline?data=%ZZ')).toThrow(
      /percent-encoding/i,
    );

    // Password-protected Bitwarden export (no items array)
    const encryptedBw = JSON.stringify({
      encrypted: true,
      passwordProtected: true,
      encKeyValidation_DO_NOT_EDIT: 'test',
      data: 'encrypted-blob',
    });
    expect(detectImportFormat(encryptedBw)).toBe('bitwarden');
    await expect(importFromContent(encryptedBw)).rejects.toThrow(/Encrypted Bitwarden JSON/i);
  });
});

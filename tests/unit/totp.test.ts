import { afterEach, describe, expect, it, vi } from 'vitest';
import { bytesToBase32 } from '../../src/core/crypto/base32';
import {
  clearTotpKeyCache,
  formatOtpCode,
  generateHotp,
  generateTotp,
  generateTotpWithGuard,
  getTotpWindowInfo,
} from '../../src/core/otp/totp';
import { parseOtpAuthUri } from '../../src/core/otp/uri';

// RFC 6238 Appendix B test secrets:
// SHA1:   "12345678901234567890" (20 bytes) -> GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
// SHA256: "12345678901234567890123456789012" (32 bytes)
// SHA512: "1234567890123456789012345678901234567890123456789012345678901234" (64 bytes)
const SECRET_20 = bytesToBase32(new TextEncoder().encode('12345678901234567890'));
const SECRET_32 = bytesToBase32(new TextEncoder().encode('12345678901234567890123456789012'));
const SECRET_64 = bytesToBase32(
  new TextEncoder().encode('1234567890123456789012345678901234567890123456789012345678901234'),
);

describe('RFC 6238 Appendix B TOTP test vectors', () => {
  it('encodes the standard 20-byte ASCII test secret identically to RFC Base32', () => {
    expect(SECRET_20).toBe('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  });

  const vectors: Array<{
    unixSeconds: number;
    sha1: string;
    sha256: string;
    sha512: string;
  }> = [
    { unixSeconds: 59, sha1: '94287082', sha256: '46119246', sha512: '90693936' },
    { unixSeconds: 1111111109, sha1: '07081804', sha256: '68084774', sha512: '25091201' },
    { unixSeconds: 1111111111, sha1: '14050471', sha256: '67062674', sha512: '99943326' },
    { unixSeconds: 1234567890, sha1: '89005924', sha256: '91819424', sha512: '93441116' },
    { unixSeconds: 2000000000, sha1: '69279037', sha256: '90698825', sha512: '38618901' },
    // Beyond 32-bit Y2038 boundary (20000000000s -> year 2603)
    { unixSeconds: 20000000000, sha1: '65353130', sha256: '77737706', sha512: '47863826' },
  ];

  for (const vec of vectors) {
    it(`matches SHA1, SHA256, and SHA512 vectors at T=${vec.unixSeconds}s`, async () => {
      const ms = vec.unixSeconds * 1000;
      const c1 = await generateTotp(SECRET_20, { algorithm: 'SHA1', digits: 8, period: 30 }, ms);
      const c256 = await generateTotp(
        SECRET_32,
        { algorithm: 'SHA256', digits: 8, period: 30 },
        ms,
      );
      const c512 = await generateTotp(
        SECRET_64,
        { algorithm: 'SHA512', digits: 8, period: 30 },
        ms,
      );

      expect(c1).toBe(vec.sha1);
      expect(c256).toBe(vec.sha256);
      expect(c512).toBe(vec.sha512);
    });
  }
});

describe('RFC 4226 HOTP & Steam Guard', () => {
  const rfc4226Expected = [
    '755224',
    '287082',
    '359152',
    '969429',
    '338314',
    '254676',
    '287922',
    '162583',
    '399871',
    '520489',
  ];

  it('matches all 10 RFC 4226 Appendix D HOTP vectors', async () => {
    for (let counter = 0; counter < rfc4226Expected.length; counter++) {
      const code = await generateHotp(SECRET_20, counter, { algorithm: 'SHA1', digits: 6 });
      expect(code).toBe(rfc4226Expected[counter]);
    }
  });

  it('generates 5-character Steam Guard codes using the Steam alphabet', async () => {
    const code = await generateTotp(
      SECRET_20,
      { kind: 'steam', algorithm: 'SHA1', digits: 5, period: 30 },
      59_000,
    );
    expect(code).toMatch(/^[23456789BCDFGHJKMNPQRTVWXY]{5}$/);
  });
});

describe('Smart Next-Window Guard & Formatting', () => {
  it('activates next-window guard when < 2000ms remain in current window', async () => {
    // 28.5s into a 30s window -> 1500ms remaining
    const guarded = await generateTotpWithGuard(
      SECRET_20,
      { algorithm: 'SHA1', digits: 6, period: 30 },
      28_500,
    );
    const nextWindowCode = await generateTotp(
      SECRET_20,
      { algorithm: 'SHA1', digits: 6, period: 30 },
      30_000,
    );
    expect(guarded.isNextWindow).toBe(true);
    expect(guarded.waitMs).toBe(1500);
    expect(guarded.code).toBe(nextWindowCode);
  });

  it('uses current window when >= 2000ms remain', async () => {
    const info = getTotpWindowInfo(30, 27_000);
    expect(info.shouldUseNextWindow).toBe(false);
    expect(info.remainingMs).toBe(3000);

    const guarded = await generateTotpWithGuard(
      SECRET_20,
      { algorithm: 'SHA1', digits: 6, period: 30 },
      27_000,
    );
    const currentCode = await generateTotp(
      SECRET_20,
      { algorithm: 'SHA1', digits: 6, period: 30 },
      27_000,
    );
    expect(guarded.isNextWindow).toBe(false);
    expect(guarded.waitMs).toBe(0);
    expect(guarded.code).toBe(currentCode);
  });

  it('formats 6-digit and 8-digit codes with middle space', () => {
    expect(formatOtpCode('123456')).toBe('123 456');
    expect(formatOtpCode('12345678')).toBe('1234 5678');
    expect(formatOtpCode('BCD23')).toBe('BCD23');
  });
});

describe('otpauth:// Steam & algorithm normalization', () => {
  it('accepts otpauth://steam/ URIs and respects explicit non-Steam digits for Steam issuer', () => {
    const directSteam = parseOtpAuthUri('otpauth://steam/Steam:gamer42?secret=JBSWY3DPEHPK3PXP');
    expect(directSteam.kind).toBe('steam');
    expect(directSteam.digits).toBe(5);

    const explicitSix = parseOtpAuthUri(
      'otpauth://totp/Steam:gamer42?secret=JBSWY3DPEHPK3PXP&issuer=Steam&digits=6',
    );
    expect(explicitSix.kind).toBe('totp');
    expect(explicitSix.digits).toBe(6);

    const inferredSteam = parseOtpAuthUri(
      'otpauth://totp/Steam:gamer42?secret=JBSWY3DPEHPK3PXP&issuer=Steam',
    );
    expect(inferredSteam.kind).toBe('steam');
    expect(inferredSteam.digits).toBe(5);
  });

  it('normalizes hyphenated and HMAC-prefixed algorithms and rejects MD5', () => {
    expect(
      parseOtpAuthUri(
        'otpauth://totp/Acme:u?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-256',
      ).algorithm,
    ).toBe('SHA256');
    expect(
      parseOtpAuthUri(
        'otpauth://totp/Acme:u?secret=JBSWY3DPEHPK3PXP&algorithm=HMAC-SHA256',
      ).algorithm,
    ).toBe('SHA256');
    expect(
      parseOtpAuthUri(
        'otpauth://totp/Acme:u?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-512',
      ).algorithm,
    ).toBe('SHA512');
    expect(() =>
      parseOtpAuthUri('otpauth://totp/Acme:u?secret=JBSWY3DPEHPK3PXP&algorithm=MD5'),
    ).toThrow(/MD5/i);
  });
});

describe('HMAC CryptoKey LRU cache & input validation', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    clearTotpKeyCache();
  });

  it('caches imported HMAC CryptoKeys per normalized secret+algorithm and clears on clearTotpKeyCache()', async () => {
    clearTotpKeyCache();
    const importSpy = vi.spyOn(globalThis.crypto.subtle, 'importKey');

    const c1 = await generateTotp(SECRET_20, { algorithm: 'SHA1', digits: 6, period: 30 }, 59_000);
    const c2 = await generateTotp('gezd gnbv-gy3t qojq gezd gnbv gy3t qojq', { algorithm: 'SHA1', digits: 6, period: 30 }, 89_000);
    const c3 = await generateTotp(SECRET_20, { algorithm: 'SHA1', digits: 6, period: 30 }, 119_000);
    expect(c1).toHaveLength(6);
    expect(c2).toHaveLength(6);
    expect(c3).toHaveLength(6);
    expect(importSpy).toHaveBeenCalledTimes(1);

    // Different algorithm uses distinct cache entry
    await generateTotp(SECRET_20, { algorithm: 'SHA256', digits: 6, period: 30 }, 59_000);
    expect(importSpy).toHaveBeenCalledTimes(2);

    // Clearing cache forces fresh importKey
    clearTotpKeyCache();
    await generateTotp(SECRET_20, { algorithm: 'SHA1', digits: 6, period: 30 }, 59_000);
    expect(importSpy).toHaveBeenCalledTimes(3);
  });

  it('evicts oldest entries beyond 256-entry LRU limit and validates counter/period', async () => {
    clearTotpKeyCache();
    const importSpy = vi.spyOn(globalThis.crypto.subtle, 'importKey');

    const makeSecret = (i: number) => {
      const bytes = new Uint8Array(10);
      bytes[0] = i & 0xff;
      bytes[1] = (i >> 8) & 0xff;
      return bytesToBase32(bytes);
    };

    const firstSecret = makeSecret(0);
    await generateTotp(firstSecret, { algorithm: 'SHA1' }, 30_000);
    expect(importSpy).toHaveBeenCalledTimes(1);

    // Fill 256 more distinct keys -> evicts firstSecret
    for (let i = 1; i <= 256; i++) {
      await generateTotp(makeSecret(i), { algorithm: 'SHA1' }, 30_000);
    }
    expect(importSpy).toHaveBeenCalledTimes(257);

    // Re-accessing firstSecret must re-import since it was evicted
    await generateTotp(firstSecret, { algorithm: 'SHA1' }, 30_000);
    expect(importSpy).toHaveBeenCalledTimes(258);

    await expect(generateHotp(SECRET_20, -1)).rejects.toThrow(/non-negative/i);
    const guarded = await generateTotpWithGuard(SECRET_20, { period: 0 }, 29_000);
    expect(guarded.remainingSeconds).toBe(30);
  });
});

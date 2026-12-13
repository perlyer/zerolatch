import { BRAND } from '../../config/brand';
import { base32ToBytes, normalizeBase32 } from '../crypto/base32';
import { wipeBytes } from '../crypto/bytes';
import type { OtpAlgorithm, OtpKind } from '../types';

const STEAM_ALPHABET = '23456789BCDFGHJKMNPQRTVWXY';
const MAX_TOTP_KEY_CACHE_SIZE = 256;

const HASH_ALG_MAP: Record<OtpAlgorithm, 'SHA-1' | 'SHA-256' | 'SHA-512'> = {
  SHA1: 'SHA-1',
  SHA256: 'SHA-256',
  SHA512: 'SHA-512',
};

const hmacKeyCache = new Map<string, Promise<CryptoKey>>();

/**
 * Clears cached WebCrypto HMAC CryptoKeys (e.g., on vault lock or test teardown).
 */
export function clearTotpKeyCache(): void {
  hmacKeyCache.clear();
}

async function getOrImportHmacKey(
  normalizedSecret: string,
  algorithm: OtpAlgorithm,
): Promise<CryptoKey> {
  const hashName = HASH_ALG_MAP[algorithm];
  if (!hashName) {
    throw new Error(`Unsupported OTP algorithm: ${String(algorithm)}`);
  }

  const cacheKey = `${normalizedSecret}:${algorithm}`;
  const cached = hmacKeyCache.get(cacheKey);
  if (cached) {
    // Refresh LRU position
    hmacKeyCache.delete(cacheKey);
    hmacKeyCache.set(cacheKey, cached);
    return cached;
  }

  const keyBytes = base32ToBytes(normalizedSecret);
  if (keyBytes.byteLength === 0) {
    throw new Error('OTP secret is empty');
  }

  const importPromise = (async () => {
    try {
      return await globalThis.crypto.subtle.importKey(
        'raw',
        keyBytes,
        { name: 'HMAC', hash: { name: hashName } },
        false,
        ['sign'],
      );
    } finally {
      wipeBytes(keyBytes);
    }
  })();

  if (hmacKeyCache.size >= MAX_TOTP_KEY_CACHE_SIZE) {
    const oldestKey = hmacKeyCache.keys().next().value;
    if (oldestKey !== undefined) {
      hmacKeyCache.delete(oldestKey);
    }
  }
  hmacKeyCache.set(cacheKey, importPromise);

  try {
    return await importPromise;
  } catch (err) {
    if (hmacKeyCache.get(cacheKey) === importPromise) {
      hmacKeyCache.delete(cacheKey);
    }
    throw err;
  }
}

export interface HotpOptions {
  algorithm?: OtpAlgorithm;
  digits?: 5 | 6 | 7 | 8;
  kind?: OtpKind;
}

export interface TotpOptions extends HotpOptions {
  period?: number;
}

export interface TotpWindowInfo {
  windowIndex: bigint;
  remainingMs: number;
  remainingSeconds: number;
  progress: number;
  shouldUseNextWindow: boolean;
}

export interface GuardedTotpResult {
  code: string;
  isNextWindow: boolean;
  waitMs: number;
  remainingSeconds: number;
}

/**
 * Computes RFC 4226 HOTP / Steam Guard code using 64-bit big-endian counter (Y2038+ safe).
 */
export async function generateHotp(
  secretBase32: string,
  counter: bigint | number,
  options: HotpOptions = {},
): Promise<string> {
  const algorithm = options.algorithm ?? 'SHA1';
  const kind = options.kind ?? 'totp';
  const digits = kind === 'steam' ? 5 : (options.digits ?? 6);
  const counterBigInt = typeof counter === 'bigint' ? counter : BigInt(counter);
  if (counterBigInt < 0n) {
    throw new RangeError('OTP counter must be non-negative');
  }

  const normalizedSecret = normalizeBase32(secretBase32);
  if (normalizedSecret.length === 0) {
    throw new Error('OTP secret is empty');
  }

  const counterBuffer = new ArrayBuffer(8);
  const view = new DataView(counterBuffer);
  view.setBigUint64(0, counterBigInt, false);

  const hmacKey = await getOrImportHmacKey(normalizedSecret, algorithm);
  const signature = await globalThis.crypto.subtle.sign('HMAC', hmacKey, counterBuffer);
  const hmac = new Uint8Array(signature);
  const offset = (hmac[hmac.length - 1] ?? 0) & 0x0f;

  const binCode =
    (((hmac[offset] ?? 0) & 0x7f) << 24) |
    (((hmac[offset + 1] ?? 0) & 0xff) << 16) |
    (((hmac[offset + 2] ?? 0) & 0xff) << 8) |
    ((hmac[offset + 3] ?? 0) & 0xff);

  if (kind === 'steam') {
    let codeValue = binCode >>> 0;
    let out = '';
    for (let i = 0; i < 5; i++) {
      out += STEAM_ALPHABET[codeValue % STEAM_ALPHABET.length]!;
      codeValue = Math.floor(codeValue / STEAM_ALPHABET.length);
    }
    return out;
  }

  const mod = 10 ** digits;
  const otp = (binCode >>> 0) % mod;
  return otp.toString(10).padStart(digits, '0');
}

export function getTotpWindowInfo(period = 30, unixMs = Date.now()): TotpWindowInfo {
  const safePeriod = Number.isFinite(period) && period > 0 ? period : 30;
  const periodMs = safePeriod * 1000;
  const unixSeconds = Math.floor(unixMs / 1000);
  const windowIndex = BigInt(Math.floor(unixSeconds / safePeriod));
  const elapsedInWindowMs = ((unixMs % periodMs) + periodMs) % periodMs;
  const remainingMs = periodMs - elapsedInWindowMs;
  const remainingSeconds = Math.ceil(remainingMs / 1000);
  const progress = Math.max(0, Math.min(1, remainingMs / periodMs));

  return {
    windowIndex,
    remainingMs,
    remainingSeconds,
    progress,
    shouldUseNextWindow: remainingMs < BRAND.smartNextWindowThresholdMs,
  };
}

export async function generateTotp(
  secretBase32: string,
  options: TotpOptions = {},
  unixMs = Date.now(),
): Promise<string> {
  const period = options.period ?? 30;
  const { windowIndex } = getTotpWindowInfo(period, unixMs);
  return generateHotp(secretBase32, windowIndex, options);
}

/**
 * Smart Next-Window Guard:
 * If the active window has < 2 seconds left, generates the code for the next window
 * and returns the micro-delay (`waitMs`) until that window becomes active.
 */
export async function generateTotpWithGuard(
  secretBase32: string,
  options: TotpOptions = {},
  unixMs = Date.now(),
): Promise<GuardedTotpResult> {
  const rawPeriod = options.period ?? 30;
  const safePeriod = Number.isFinite(rawPeriod) && rawPeriod > 0 ? rawPeriod : 30;
  const info = getTotpWindowInfo(safePeriod, unixMs);

  if (info.shouldUseNextWindow) {
    const code = await generateHotp(secretBase32, info.windowIndex + 1n, options);
    return {
      code,
      isNextWindow: true,
      waitMs: info.remainingMs,
      remainingSeconds: safePeriod,
    };
  }

  const code = await generateHotp(secretBase32, info.windowIndex, options);
  return {
    code,
    isNextWindow: false,
    waitMs: 0,
    remainingSeconds: info.remainingSeconds,
  };
}

export function formatOtpCode(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

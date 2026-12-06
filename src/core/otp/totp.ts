import { BRAND } from '../../config/brand';
import { base32ToBytes } from '../crypto/base32';
import { toArrayBuffer } from '../crypto/bytes';
import type { OtpAlgorithm, OtpKind } from '../types';

const STEAM_ALPHABET = '23456789BCDFGHJKMNPQRTVWXY';

const HASH_ALG_MAP: Record<OtpAlgorithm, 'SHA-1' | 'SHA-256' | 'SHA-512'> = {
  SHA1: 'SHA-1',
  SHA256: 'SHA-256',
  SHA512: 'SHA-512',
};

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

  const keyBytes = base32ToBytes(secretBase32);
  if (keyBytes.byteLength === 0) {
    throw new Error('OTP secret is empty');
  }

  const counterBuffer = new ArrayBuffer(8);
  const view = new DataView(counterBuffer);
  view.setBigUint64(0, BigInt(counter), false);

  const hmacKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'HMAC', hash: { name: HASH_ALG_MAP[algorithm] } },
    false,
    ['sign'],
  );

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
  const safePeriod = period > 0 ? period : 30;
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
  const period = options.period ?? 30;
  const info = getTotpWindowInfo(period, unixMs);

  if (info.shouldUseNextWindow) {
    const code = await generateHotp(secretBase32, info.windowIndex + 1n, options);
    return {
      code,
      isNextWindow: true,
      waitMs: info.remainingMs,
      remainingSeconds: period,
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

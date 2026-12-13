import { isValidBase32, normalizeBase32 } from '../crypto/base32';
import type { OtpAlgorithm, OtpEntry, OtpEntryDraft, OtpKind } from '../types';
import { parseIssuerAndAccount } from './labelParser';

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

export function normalizeOtpAlgorithm(raw?: string | null): OtpAlgorithm {
  const upper = (raw ?? 'SHA1').trim().toUpperCase();
  if (!upper) return 'SHA1';
  const normalized = upper.replace(/^HMAC[-_]?/, '').replace(/[-_\s]/g, '');
  if (!normalized || normalized === 'SHA1') return 'SHA1';
  if (normalized === 'SHA256') return 'SHA256';
  if (normalized === 'SHA512') return 'SHA512';
  throw new Error(`Unsupported OTP algorithm: ${raw?.trim()}`);
}

function parseDigits(raw: string | null, kind: OtpKind): 5 | 6 | 7 | 8 {
  if (kind === 'steam') return 5;
  const n = Number.parseInt(raw ?? '6', 10);
  if (n === 5 || n === 6 || n === 7 || n === 8) return n;
  return 6;
}

export function parseOtpAuthUri(rawUri: string): OtpEntryDraft {
  const trimmed = rawUri.trim();
  if (!trimmed.toLowerCase().startsWith('otpauth://')) {
    throw new Error('URI must start with otpauth://');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Malformed otpauth:// URI');
  }

  const rawType = parsed.hostname.toLowerCase();
  if (rawType !== 'totp' && rawType !== 'hotp' && rawType !== 'steam') {
    throw new Error(`Unsupported OTP type: ${rawType}`);
  }

  const secretParam = parsed.searchParams.get('secret');
  if (!secretParam) {
    throw new Error('otpauth:// URI is missing required "secret" parameter');
  }
  const secretBase32 = normalizeBase32(secretParam);
  if (!isValidBase32(secretBase32) || secretBase32.length < 8 || secretBase32.length > 2048) {
    throw new Error('Invalid Base32 secret in otpauth:// URI');
  }

  // Path starts with '/' -> strip leading slash, then split label & query issuer
  const rawLabel = parsed.pathname.replace(/^\/+/, '');
  const decodedLabel = safeDecode(rawLabel);

  const queryIssuer = parsed.searchParams.get('issuer')?.trim() ?? '';
  const { issuer, accountName: cleanAccount } = parseIssuerAndAccount(queryIssuer, decodedLabel);

  const digitsParam = parsed.searchParams.get('digits')?.trim();
  const hasExplicitNonSteamDigits =
    digitsParam === '6' || digitsParam === '7' || digitsParam === '8';
  const encoderParam = parsed.searchParams.get('encoder')?.toLowerCase();
  const isSteam =
    rawType === 'steam' ||
    encoderParam === 'steam' ||
    trimmed.toLowerCase().includes('encoder=steam') ||
    (issuer.toLowerCase() === 'steam' && !hasExplicitNonSteamDigits);

  const kind: OtpKind = isSteam ? 'steam' : rawType;
  const algorithm = normalizeOtpAlgorithm(parsed.searchParams.get('algorithm'));
  const digits = parseDigits(parsed.searchParams.get('digits'), kind);

  const periodRaw = Number.parseInt(parsed.searchParams.get('period') ?? '30', 10);
  const period =
    Number.isFinite(periodRaw) && periodRaw > 0 && periodRaw <= 86400 ? periodRaw : 30;

  let counter: number | undefined;
  if (kind === 'hotp') {
    const counterRaw = Number.parseInt(parsed.searchParams.get('counter') ?? '0', 10);
    counter = Number.isSafeInteger(counterRaw) && counterRaw >= 0 ? counterRaw : 0;
  }

  return {
    issuer,
    accountName: cleanAccount,
    secretBase32,
    kind,
    algorithm,
    digits,
    period,
    ...(counter !== undefined ? { counter } : {}),
  };
}

export function serializeOtpAuthUri(
  entry: Pick<
    OtpEntry,
    'issuer' | 'accountName' | 'secretBase32' | 'kind' | 'algorithm' | 'digits' | 'period' | 'counter'
  >,
): string {
  const type = entry.kind === 'hotp' ? 'hotp' : 'totp';
  const cleanIssuer = entry.issuer.trim();
  const cleanAccount = entry.accountName.trim();
  const label = cleanIssuer
    ? `${encodeURIComponent(cleanIssuer)}:${encodeURIComponent(cleanAccount)}`
    : encodeURIComponent(cleanAccount);

  const params = new URLSearchParams();
  params.set('secret', normalizeBase32(entry.secretBase32));
  if (cleanIssuer) {
    params.set('issuer', cleanIssuer);
  }
  if (entry.algorithm !== 'SHA1') {
    params.set('algorithm', entry.algorithm);
  }
  if (entry.kind === 'steam') {
    params.set('encoder', 'steam');
    params.set('digits', '5');
  } else {
    params.set('digits', String(entry.digits));
  }
  if (type === 'totp' && entry.period !== 30) {
    params.set('period', String(entry.period));
  }
  if (type === 'hotp') {
    params.set('counter', String(entry.counter ?? 0));
  }

  return `otpauth://${type}/${label}?${params.toString()}`;
}

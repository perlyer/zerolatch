import type { OtpKind } from '../types';

export function normalizeOtpKind(raw: string | undefined, strict: true): OtpKind | null;
export function normalizeOtpKind(raw: string | undefined, strict?: false): OtpKind;
export function normalizeOtpKind(raw: string | undefined, strict = false): OtpKind | null {
  const low = (raw ?? 'totp').toLowerCase();
  if (low === 'totp') return 'totp';
  if (low === 'hotp') return 'hotp';
  if (low === 'steam') return 'steam';
  return strict ? null : 'totp';
}

export function clampOtpDigits(raw: number | undefined, kind: OtpKind): 5 | 6 | 7 | 8 {
  if (kind === 'steam') return 5;
  const val = raw ?? 6;
  return val === 5 || val === 6 || val === 7 || val === 8 ? val : 6;
}

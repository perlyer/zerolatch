import { parse as parseDomain } from 'tldts';
import { isValidBase32, normalizeBase32 } from '../crypto/base32';
import { normalizeOtpAlgorithm, parseOtpAuthUri } from '../otp/uri';
import type { OtpEntryDraft, OtpKind } from '../types';

interface ProtonEntryFields {
  uri?: string;
  name?: string;
  issuer?: string;
  secret?: string;
  note?: string;
  type?: string;
  algorithm?: string;
  digits?: number;
  period?: number;
  counter?: number;
}

interface ProtonEntry extends ProtonEntryFields {
  content?: ProtonEntryFields;
}

interface ProtonExportFile {
  version?: number;
  entries?: ProtonEntry[];
}

interface BitwardenItem {
  name?: string;
  type?: number;
  login?: {
    username?: string;
    totp?: string | null;
    uris?: Array<{ uri?: string }>;
  };
}

interface BitwardenExportFile {
  encrypted?: boolean;
  items?: BitwardenItem[];
}

function mapKind(raw?: string): OtpKind {
  const low = (raw ?? 'totp').toLowerCase();
  if (low === 'hotp') return 'hotp';
  if (low === 'steam') return 'steam';
  return 'totp';
}

function extractDomainsFromBitwardenUris(uris?: Array<{ uri?: string }>): string[] {
  if (!Array.isArray(uris)) return [];
  const domains = new Set<string>();
  for (const u of uris) {
    if (!u || typeof u.uri !== 'string' || !u.uri.trim()) continue;
    const raw = u.uri.trim();
    try {
      const hasScheme = raw.includes('://');
      const url = new URL(hasScheme ? raw : `https://${raw}`);
      if (url.protocol !== 'http:' && url.protocol !== 'https:') {
        continue;
      }
      const parsed = parseDomain(url.hostname);
      if (parsed.domain) {
        domains.add(parsed.domain);
      } else if (url.hostname === 'localhost' || url.hostname === '127.0.0.1') {
        domains.add(url.hostname);
      }
    } catch {
      // Ignore non-URL schemes like androidapp://
    }
  }
  return Array.from(domains);
}

export function importProtonAuthenticatorJson(jsonText: string): OtpEntryDraft[] {
  let parsed: ProtonExportFile;
  try {
    parsed = JSON.parse(jsonText) as ProtonExportFile;
  } catch {
    throw new Error('Invalid Proton Authenticator file: could not parse JSON');
  }
  if (!Array.isArray(parsed.entries)) {
    throw new Error('Invalid Proton Authenticator JSON: missing entries array');
  }

  const out: OtpEntryDraft[] = [];
  for (const item of parsed.entries) {
    if (!item || typeof item !== 'object') continue;
    const c = item.content ?? item;
    if (!c || typeof c !== 'object') continue;
    if (typeof c.uri === 'string' && c.uri.trim().toLowerCase().startsWith('otpauth://')) {
      try {
        const draft = parseOtpAuthUri(c.uri);
        const isGenericAccount =
          !draft.accountName.trim() ||
          draft.accountName === 'Account' ||
          draft.accountName === 'Unknown Service' ||
          draft.accountName === draft.issuer;
        if (c.issuer?.trim()) draft.issuer = c.issuer.trim();
        if (c.name?.trim() && (isGenericAccount || draft.accountName === draft.issuer)) {
          draft.accountName = c.name.trim();
        }
        out.push(draft);
        continue;
      } catch {
        // Fall through to structured fields
      }
    }

    const secretBase32 = normalizeBase32(c.secret ?? '');
    if (!isValidBase32(secretBase32) || secretBase32.length < 8) continue;

    const kind = mapKind(c.type);
    const rawDigits = c.digits ?? (kind === 'steam' ? 5 : 6);
    const digits: 5 | 6 | 7 | 8 =
      rawDigits === 5 || rawDigits === 6 || rawDigits === 7 || rawDigits === 8 ? rawDigits : 6;

    out.push({
      issuer: c.issuer?.trim() || c.name?.trim() || 'Unknown Service',
      accountName: c.name?.trim() || c.issuer?.trim() || 'Account',
      secretBase32,
      kind,
      algorithm: normalizeOtpAlgorithm(c.algorithm),
      digits: kind === 'steam' ? 5 : digits,
      period: c.period && c.period > 0 ? c.period : 30,
      ...(kind === 'hotp' ? { counter: c.counter ?? 0 } : {}),
    });
  }

  return out;
}

export function importBitwardenJson(jsonText: string): OtpEntryDraft[] {
  let parsed: BitwardenExportFile;
  try {
    parsed = JSON.parse(jsonText) as BitwardenExportFile;
  } catch {
    throw new Error('Invalid Bitwarden export file: could not parse JSON');
  }
  if (parsed.encrypted) {
    throw new Error(
      'Encrypted Bitwarden JSON is not supported directly; export unencrypted JSON or decrypt via Bitwarden CLI',
    );
  }
  if (!Array.isArray(parsed.items)) {
    throw new Error('Invalid Bitwarden JSON: missing items array');
  }

  const out: OtpEntryDraft[] = [];
  for (const item of parsed.items) {
    if (!item || typeof item !== 'object') continue;
    const rawTotp = item.login?.totp?.trim();
    if (!rawTotp) continue;

    const allowedDomains = extractDomainsFromBitwardenUris(item.login?.uris);

    if (rawTotp.toLowerCase().startsWith('otpauth://')) {
      try {
        const draft = parseOtpAuthUri(rawTotp);
        if (draft.issuer === 'Unknown Service' && item.name?.trim()) {
          draft.issuer = item.name.trim();
        }
        if (item.login?.username?.trim() && draft.accountName === draft.issuer) {
          draft.accountName = item.login.username.trim();
        }
        draft.allowedDomains = allowedDomains;
        out.push(draft);
        continue;
      } catch {
        continue;
      }
    }

    if (rawTotp.toLowerCase().startsWith('steam://')) {
      const secretBase32 = normalizeBase32(rawTotp.slice('steam://'.length));
      if (!isValidBase32(secretBase32) || secretBase32.length < 8) continue;
      out.push({
        issuer: item.name?.trim() || 'Steam',
        accountName: item.login?.username?.trim() || 'Steam',
        secretBase32,
        kind: 'steam',
        algorithm: 'SHA1',
        digits: 5,
        period: 30,
        allowedDomains,
      });
      continue;
    }

    // Raw Base32 secret in Bitwarden login.totp
    const secretBase32 = normalizeBase32(rawTotp);
    if (!isValidBase32(secretBase32) || secretBase32.length < 8) continue;

    out.push({
      issuer: item.name?.trim() || allowedDomains[0] || 'Unknown Service',
      accountName: item.login?.username?.trim() || item.name?.trim() || 'Account',
      secretBase32,
      kind: 'totp',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
      allowedDomains,
    });
  }

  return out;
}

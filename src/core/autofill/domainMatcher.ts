import { parse as parseDomain } from 'tldts';
import { ISSUER_DOMAIN_DIRECTORY } from './domainDirectory';

export function isLocalDevelopmentHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === 'localhost' || lower === '127.0.0.1' || lower === '[::1]' || lower === '::1';
}

export function extractOrigin(rawUrl: string): string | null {
  try {
    const url = new URL(rawUrl);
    if (url.protocol === 'https:') return url.origin;
    if (url.protocol === 'http:' && isLocalDevelopmentHost(url.hostname)) return url.origin;
    return null;
  } catch {
    return null;
  }
}

export function extractEtldPlusOne(rawUrl: string): string | null {
  try {
    const url = new URL(rawUrl);
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocalDevelopmentHost(url.hostname))) {
      return null;
    }

    const hostname = url.hostname.toLowerCase();
    if (isLocalDevelopmentHost(hostname)) {
      return hostname === '[::1]' || hostname === '::1' ? '::1' : hostname;
    }

    const parsed = parseDomain(hostname);
    if (!parsed.domain || parsed.isIp) {
      return null;
    }
    return parsed.domain.toLowerCase();
  } catch {
    return null;
  }
}

export function normalizeDomainEntry(domainOrUrl: string): string | null {
  const trimmed = domainOrUrl.trim().toLowerCase();
  if (!trimmed) return null;
  if (trimmed.includes('://')) {
    return extractEtldPlusOne(trimmed);
  }
  if (isLocalDevelopmentHost(trimmed)) {
    return trimmed === '[::1]' || trimmed === '::1' ? '::1' : trimmed;
  }
  const parsed = parseDomain(trimmed);
  if (!parsed.domain || parsed.isIp) return null;
  return parsed.domain.toLowerCase();
}

function matchesNormalizedEtld(pageEtld: string, allowedDomains: string[]): boolean {
  for (const rawAllowed of allowedDomains) {
    const allowedEtld = normalizeDomainEntry(rawAllowed);
    if (allowedEtld && allowedEtld === pageEtld) {
      return true;
    }
  }
  return false;
}

/**
 * Anti-phishing strict domain match:
 * - Only HTTPS pages (or HTTP localhost/127.0.0.1 for local SSO testing)
 * - Exact eTLD+1 match via tldts (`github.com` matches `gist.github.com`,
 *   strictly rejects `github.com.evil.org` and `mygithub.com`).
 */
export function isDomainMatch(pageUrl: string, allowedDomains: string[]): boolean {
  const pageEtld = extractEtldPlusOne(pageUrl);
  if (!pageEtld) return false;
  return matchesNormalizedEtld(pageEtld, allowedDomains);
}

interface CompiledIssuerMatcher {
  key: string;
  parenKey: string;
  prefixBoundaryRe: RegExp;
  normalizedDomains: string[];
}

const COMPILED_ISSUER_MATCHERS: CompiledIssuerMatcher[] = Object.entries(
  ISSUER_DOMAIN_DIRECTORY,
).map(([key, domains]) => {
  const escapedKey = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const normalizedDomains: string[] = [];
  for (const d of domains) {
    const normalized = normalizeDomainEntry(d);
    if (normalized) normalizedDomains.push(normalized);
  }
  return {
    key,
    parenKey: `(${key})`,
    prefixBoundaryRe: new RegExp(`^${escapedKey}(?:[\\s._-]|$)`),
    normalizedDomains,
  };
});

export function suggestDomainsForIssuer(issuer: string): string[] {
  const clean = issuer.trim().toLowerCase();
  if (!clean) return [];

  const matched = new Set<string>();
  const compact = clean.replace(/[^a-z0-9]/g, '');

  for (const entry of COMPILED_ISSUER_MATCHERS) {
    if (
      clean === entry.key ||
      compact === entry.key ||
      entry.prefixBoundaryRe.test(clean) ||
      clean.includes(entry.parenKey)
    ) {
      for (const normalized of entry.normalizedDomains) {
        matched.add(normalized);
      }
    }
  }

  // If issuer looks directly like a domain name (e.g., "vault.company.com")
  if (clean.includes('.') && !clean.includes(' ')) {
    const parsed = normalizeDomainEntry(clean);
    if (parsed) matched.add(parsed);
  }

  return Array.from(matched);
}

const EMAIL_TOKEN_RE = /[^\s@]+@[^\s@]+\.[^\s@]+/g;

/**
 * Extracts normalized eTLD+1 domain tokens from an account label while ignoring
 * email addresses (so `user@gmail.com` never matches `google.com`).
 */
export function extractDomainsFromAccountLabel(accountName: string): string[] {
  const withoutEmails = accountName.replace(EMAIL_TOKEN_RE, ' ');
  const matches = withoutEmails.match(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b/gi);
  if (!matches) return [];

  const unique = new Set<string>();
  for (const candidate of matches) {
    // Handle labels like "okx.com-9301773888" where an account ID suffix trails a real TLD
    const dotIdx = candidate.lastIndexOf('.');
    if (dotIdx > 0) {
      const tldPart = candidate.slice(dotIdx + 1);
      const hyphenIdx = tldPart.indexOf('-');
      if (hyphenIdx > 0 && !tldPart.toLowerCase().startsWith('xn--')) {
        const stripped = `${candidate.slice(0, dotIdx + 1)}${tldPart.slice(0, hyphenIdx)}`;
        const strippedParsed = parseDomain(stripped);
        if (strippedParsed.domain && (strippedParsed.isIcann || strippedParsed.isPrivate)) {
          unique.add(strippedParsed.domain.toLowerCase());
          continue;
        }
      }
    }

    const normalized = normalizeDomainEntry(candidate);
    if (normalized) {
      unique.add(normalized);
    }
  }
  return Array.from(unique);
}

/**
 * Matches a vault entry against a page URL using:
 * 1) Explicit allowedDomains (strict eTLD+1)
 * 2) Offline domainDirectory + domain-like issuer lookup
 * 3) Exact SLD brand token match (rejects substrings/phishing lookalikes like myaeza.net)
 * 4) Non-email domain or SLD tokens embedded in accountName (e.g. `okx.com-9301773888`)
 */
export function doesEntryMatchPage(
  pageUrl: string,
  entry: { issuer: string; accountName?: string; allowedDomains: string[] },
): boolean {
  const pageEtld = extractEtldPlusOne(pageUrl);
  if (!pageEtld) return false;

  if (entry.allowedDomains.length > 0) {
    return matchesNormalizedEtld(pageEtld, entry.allowedDomains);
  }

  const suggested = suggestDomainsForIssuer(entry.issuer);
  if (suggested.length > 0) {
    return matchesNormalizedEtld(pageEtld, suggested);
  }

  const sld = parseDomain(pageEtld).domainWithoutSuffix?.toLowerCase();
  if (!sld || sld.length < 3) return false;

  const lowerIssuer = entry.issuer.trim().toLowerCase();
  if (!lowerIssuer.includes('.')) {
    const compactIssuer = lowerIssuer.replace(/[^a-z0-9]/g, '');
    const firstToken = lowerIssuer.split(/[^a-z0-9\u0400-\u04ff]+/).find(Boolean) ?? '';

    if (compactIssuer === sld || firstToken === sld) {
      return true;
    }
  }

  if (entry.accountName) {
    const accountDomains = extractDomainsFromAccountLabel(entry.accountName);
    if (accountDomains.length > 0) {
      return matchesNormalizedEtld(pageEtld, accountDomains);
    }

    const isGenericIssuer =
      !lowerIssuer || lowerIssuer === 'unknown' || lowerIssuer === 'unknown service';
    if (isGenericIssuer) {
      const cleanAccount = entry.accountName.replace(EMAIL_TOKEN_RE, ' ').trim().toLowerCase();
      const firstDelimitedToken = cleanAccount.split(/\s+/).find(Boolean) ?? '';
      if (!firstDelimitedToken.includes('.')) {
        const accountFirstToken =
          cleanAccount.split(/[^a-z0-9\u0400-\u04ff]+/).find(Boolean) ?? '';
        if (accountFirstToken === sld) {
          return true;
        }
      }
    }
  }

  return false;
}

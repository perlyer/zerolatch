import { parse as parseDomain } from 'tldts';

/**
 * Splits a raw OTP issuer and account/label pair into clean `{ issuer, accountName }`
 * without leaving domain prefixes, parenthesized accounts, or dash-separated labels
 * trapped inside `Unknown Service`.
 */
export function parseIssuerAndAccount(
  rawIssuer: string,
  rawName: string,
): { issuer: string; accountName: string } {
  let resolvedIssuer = rawIssuer.trim();
  let resolvedAccount = rawName.trim();

  const colonIdx = resolvedAccount.indexOf(':');
  if (colonIdx !== -1) {
    const prefix = resolvedAccount.slice(0, colonIdx).trim();
    const suffix = resolvedAccount.slice(colonIdx + 1).trim();
    if (!resolvedIssuer && prefix) {
      resolvedIssuer = prefix;
    }
    resolvedAccount = suffix || resolvedAccount;
  }

  if (!resolvedIssuer && resolvedAccount) {
    const domainPrefixMatch = resolvedAccount.match(/^([a-z0-9-]+(?:\.[a-z0-9-]+)+)[-_](.+)$/i);
    if (domainPrefixMatch?.[1] && domainPrefixMatch[2] && !domainPrefixMatch[2].includes('@')) {
      const parsed = parseDomain(domainPrefixMatch[1]);
      if (parsed.isIcann && parsed.domain) {
        resolvedIssuer = domainPrefixMatch[1];
        resolvedAccount = domainPrefixMatch[2].trim();
      }
    }
  }

  if (!resolvedIssuer && resolvedAccount) {
    const parenMatch = resolvedAccount.match(/^([^()]+?)\s*\(([^()]+)\)$/);
    if (parenMatch?.[1]?.trim() && parenMatch[2]?.trim()) {
      resolvedIssuer = parenMatch[1].trim();
      resolvedAccount = parenMatch[2].trim();
    }
  }

  if (!resolvedIssuer && resolvedAccount) {
    const dashMatch = resolvedAccount.match(/^([^-]+?)\s+-\s+(.+)$/);
    if (dashMatch?.[1]?.trim() && dashMatch[2]?.trim()) {
      resolvedIssuer = dashMatch[1].trim();
      resolvedAccount = dashMatch[2].trim();
    }
  }

  const issuer = resolvedIssuer || 'Unknown Service';
  const accountName = resolvedAccount || resolvedIssuer || 'Account';
  return { issuer, accountName };
}

import { normalizeBase32 } from '../crypto/base32';
import type { OtpEntry, OtpEntryDraft } from '../types';

export interface DeduplicationPreviewItem {
  index: number;
  draft: OtpEntryDraft;
  normalizedSecret: string;
  status: 'new' | 'duplicate';
  existingEntryId?: string;
  existingIssuer?: string;
  existingAccountName?: string;
  canEnrich: boolean;
}

export interface DeduplicationSummary {
  items: DeduplicationPreviewItem[];
  newCount: number;
  duplicateCount: number;
  enrichableCount: number;
}

function isIssuerGeneric(issuer: string): boolean {
  const lower = issuer.trim().toLowerCase();
  return lower.length === 0 || lower === 'unknown' || lower === 'unknown service';
}

function canEnrichEntry(existing: OtpEntry, draft: OtpEntryDraft): boolean {
  if (isIssuerGeneric(existing.issuer) && !isIssuerGeneric(draft.issuer)) {
    return true;
  }
  const incomingDomains = draft.allowedDomains ?? [];
  if (incomingDomains.length === 0) return false;
  const existingSet = new Set(existing.allowedDomains);
  for (const domain of incomingDomains) {
    if (!existingSet.has(domain)) {
      return true;
    }
  }
  return false;
}

/**
 * Compares incoming OTP drafts against active vault entries (and earlier items in the same batch)
 * by normalized Base32 secret.
 */
export function previewDeduplication(
  existingEntries: OtpEntry[],
  incomingDrafts: OtpEntryDraft[],
): DeduplicationSummary {
  const activeBySecret = new Map<string, OtpEntry>();
  for (const entry of existingEntries) {
    if (entry.deletedAt) continue;
    const key = normalizeBase32(entry.secretBase32);
    if (!activeBySecret.has(key)) {
      activeBySecret.set(key, entry);
    }
  }

  const seenInBatch = new Set<string>();
  const items: DeduplicationPreviewItem[] = [];
  let newCount = 0;
  let duplicateCount = 0;
  let enrichableCount = 0;

  incomingDrafts.forEach((draft, index) => {
    const normalizedSecret = normalizeBase32(draft.secretBase32);
    const existing = activeBySecret.get(normalizedSecret);

    if (existing) {
      const enrich = canEnrichEntry(existing, draft);
      if (enrich) enrichableCount++;
      duplicateCount++;
      items.push({
        index,
        draft: { ...draft, secretBase32: normalizedSecret },
        normalizedSecret,
        status: 'duplicate',
        existingEntryId: existing.id,
        existingIssuer: existing.issuer,
        existingAccountName: existing.accountName,
        canEnrich: enrich,
      });
      return;
    }

    if (seenInBatch.has(normalizedSecret)) {
      duplicateCount++;
      items.push({
        index,
        draft: { ...draft, secretBase32: normalizedSecret },
        normalizedSecret,
        status: 'duplicate',
        canEnrich: false,
      });
      return;
    }

    seenInBatch.add(normalizedSecret);
    newCount++;
    items.push({
      index,
      draft: { ...draft, secretBase32: normalizedSecret },
      normalizedSecret,
      status: 'new',
      canEnrich: false,
    });
  });

  return {
    items,
    newCount,
    duplicateCount,
    enrichableCount,
  };
}

export function applyDeduplicatedImport(
  existingEntries: OtpEntry[],
  previewItems: DeduplicationPreviewItem[],
  options: {
    targetSpaceId: string;
    enrichExisting?: boolean;
    now?: number;
  },
): { entries: OtpEntry[]; addedCount: number; enrichedCount: number; skippedCount: number } {
  const now = options.now ?? Date.now();
  const nextEntries = existingEntries.map((e) => ({
    ...e,
    allowedDomains: [...e.allowedDomains],
    tags: [...e.tags],
  }));
  const byId = new Map(nextEntries.map((e) => [e.id, e]));

  let addedCount = 0;
  let enrichedCount = 0;
  let skippedCount = 0;

  for (const item of previewItems) {
    if (item.status === 'duplicate') {
      if (options.enrichExisting && item.existingEntryId && item.canEnrich) {
        const target = byId.get(item.existingEntryId);
        if (target) {
          let changed = false;
          if (isIssuerGeneric(target.issuer) && !isIssuerGeneric(item.draft.issuer)) {
            target.issuer = item.draft.issuer.trim();
            changed = true;
          }
          const domainSet = new Set(target.allowedDomains);
          for (const d of item.draft.allowedDomains ?? []) {
            if (!domainSet.has(d)) {
              domainSet.add(d);
              changed = true;
            }
          }
          if (changed) {
            target.allowedDomains = Array.from(domainSet);
            target.updatedAt = now;
            enrichedCount++;
            continue;
          }
        }
      }
      skippedCount++;
      continue;
    }

    nextEntries.push({
      id: globalThis.crypto.randomUUID(),
      spaceId: options.targetSpaceId,
      issuer: item.draft.issuer.trim() || 'Unknown Service',
      accountName: item.draft.accountName.trim() || item.draft.issuer.trim() || 'Account',
      secretBase32: item.normalizedSecret,
      kind: item.draft.kind,
      algorithm: item.draft.algorithm,
      digits: item.draft.digits,
      period: item.draft.period > 0 ? item.draft.period : 30,
      ...(item.draft.kind === 'hotp' ? { counter: item.draft.counter ?? 0 } : {}),
      allowedDomains: Array.from(new Set(item.draft.allowedDomains ?? [])),
      tags: Array.from(new Set(item.draft.tags ?? [])),
      favorite: item.draft.favorite ?? false,
      createdAt: now,
      updatedAt: now,
    });
    addedCount++;
  }

  return {
    entries: nextEntries,
    addedCount,
    enrichedCount,
    skippedCount,
  };
}

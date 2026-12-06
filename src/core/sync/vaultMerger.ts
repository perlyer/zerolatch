import { normalizeBase32 } from '../crypto/base32';
import type { AccountSpace, OtpEntry, VaultPayload } from '../types';

export interface MergeStats {
  addedFromRemote: number;
  updatedFromRemote: number;
  keptLocal: number;
  deduplicatedBySecret: number;
}

function mergeSpaces(localSpaces: AccountSpace[], remoteSpaces: AccountSpace[]): AccountSpace[] {
  const byId = new Map<string, AccountSpace>();
  for (const s of localSpaces) {
    byId.set(s.id, structuredClone(s));
  }

  for (const remote of remoteSpaces) {
    const local = byId.get(remote.id);
    if (!local) {
      byId.set(remote.id, structuredClone(remote));
      continue;
    }

    if (remote.updatedAt > local.updatedAt) {
      byId.set(remote.id, structuredClone(remote));
    } else if (remote.updatedAt === local.updatedAt && remote.deletedAt && !local.deletedAt) {
      byId.set(remote.id, structuredClone(remote));
    }
  }

  return Array.from(byId.values()).sort((a, b) => a.label.localeCompare(b.label));
}

function unionStrings(a: string[], b: string[]): string[] {
  return Array.from(new Set([...a, ...b]));
}

function mergeEntryFields(winner: OtpEntry, loser: OtpEntry): OtpEntry {
  const merged = structuredClone(winner);
  if (merged.kind === 'hotp') {
    merged.counter = Math.max(winner.counter ?? 0, loser.counter ?? 0);
  }
  // Use winner's allowedDomains and tags when timestamps differ so removals propagate;
  // union only on equal-timestamp concurrent edits.
  if (!merged.deletedAt && winner.updatedAt === loser.updatedAt) {
    merged.allowedDomains = unionStrings(winner.allowedDomains, loser.allowedDomains);
    merged.tags = unionStrings(winner.tags, loser.tags);
  }
  return merged;
}

/**
 * Deterministic CRDT-like element-wise vault merger (Mac <-> PC):
 * - Merges AccountSpaces and OtpEntries by `id`, picking latest `updatedAt` (honoring `deletedAt` tombstones).
 * - Preserves max HOTP counter and uses winner's `allowedDomains`/`tags` when timestamps differ (union on tie).
 * - Reconciles distinct `id` entries sharing the exact same normalized `secretBase32 + accountName`
 *   on active entries so concurrent imports on two devices never duplicate secrets.
 */
export function mergeVaults(
  local: VaultPayload,
  remote: VaultPayload,
): { merged: VaultPayload; stats: MergeStats } {
  const spaces = mergeSpaces(local.spaces, remote.spaces);
  const byId = new Map<string, OtpEntry>();
  const stats: MergeStats = {
    addedFromRemote: 0,
    updatedFromRemote: 0,
    keptLocal: 0,
    deduplicatedBySecret: 0,
  };

  for (const entry of local.entries) {
    byId.set(entry.id, {
      ...structuredClone(entry),
      secretBase32: normalizeBase32(entry.secretBase32),
    });
  }

  // Index active local entries by normalized (secretBase32, accountName) to reconcile cross-device duplicates
  const compositeToId = new Map<string, string>();
  for (const entry of byId.values()) {
    if (entry.deletedAt) continue;
    const key = `${entry.secretBase32}::${entry.accountName.trim().toLowerCase()}`;
    compositeToId.set(key, entry.id);
  }

  for (const rawRemote of remote.entries) {
    const remoteEntry: OtpEntry = {
      ...structuredClone(rawRemote),
      secretBase32: normalizeBase32(rawRemote.secretBase32),
    };

    const existingById = byId.get(remoteEntry.id);
    if (existingById) {
      if (remoteEntry.updatedAt > existingById.updatedAt) {
        byId.set(remoteEntry.id, mergeEntryFields(remoteEntry, existingById));
        stats.updatedFromRemote++;
      } else if (
        remoteEntry.updatedAt === existingById.updatedAt &&
        remoteEntry.deletedAt &&
        !existingById.deletedAt
      ) {
        byId.set(remoteEntry.id, structuredClone(remoteEntry));
        stats.updatedFromRemote++;
      } else {
        byId.set(remoteEntry.id, mergeEntryFields(existingById, remoteEntry));
        stats.keptLocal++;
      }
      continue;
    }

    const compositeKey = `${remoteEntry.secretBase32}::${remoteEntry.accountName.trim().toLowerCase()}`;
    const matchingId = compositeToId.get(compositeKey);
    if (matchingId) {
      const existingSameSecret = byId.get(matchingId)!;
      if (remoteEntry.deletedAt && !existingSameSecret.deletedAt) {
        // Tombstone wins only if newer than local entry
        if (remoteEntry.updatedAt > existingSameSecret.updatedAt) {
          byId.set(matchingId, {
            ...existingSameSecret,
            deletedAt: remoteEntry.deletedAt,
            updatedAt: remoteEntry.updatedAt,
          });
          stats.updatedFromRemote++;
        } else {
          stats.deduplicatedBySecret++;
        }
      } else if (!existingSameSecret.deletedAt) {
        const winner =
          remoteEntry.updatedAt > existingSameSecret.updatedAt
            ? { ...remoteEntry, id: existingSameSecret.id }
            : existingSameSecret;
        const loser =
          remoteEntry.updatedAt > existingSameSecret.updatedAt
            ? existingSameSecret
            : remoteEntry;
        byId.set(matchingId, mergeEntryFields(winner, loser));
        stats.deduplicatedBySecret++;
      }
      continue;
    }

    byId.set(remoteEntry.id, remoteEntry);
    if (!remoteEntry.deletedAt) {
      compositeToId.set(compositeKey, remoteEntry.id);
    }
    stats.addedFromRemote++;
  }

  const entries = Array.from(byId.values()).sort((a, b) => a.createdAt - b.createdAt);
  return {
    merged: { spaces, entries },
    stats,
  };
}

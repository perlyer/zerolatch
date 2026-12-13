import { normalizeBase32 } from '../crypto/base32';
import type { AccountSpace, OtpEntry, VaultPayload } from '../types';

export interface MergeStats {
  addedFromRemote: number;
  updatedFromRemote: number;
  keptLocal: number;
  deduplicatedBySecret: number;
}

function cloneSpace(space: AccountSpace): AccountSpace {
  return {
    ...space,
    ...(space.syncProvider ? { syncProvider: { ...space.syncProvider } } : {}),
  };
}

function cloneEntry(entry: OtpEntry, normalizedSecret?: string): OtpEntry {
  return {
    ...entry,
    secretBase32: normalizedSecret ?? normalizeBase32(entry.secretBase32),
    allowedDomains: [...(entry.allowedDomains ?? [])],
    tags: [...(entry.tags ?? [])],
  };
}

function makeCompositeKey(secretBase32: string, accountName: string): string {
  return `${secretBase32}::${accountName.trim().toLowerCase()}`;
}

function mergeSpaces(localSpaces: AccountSpace[], remoteSpaces: AccountSpace[]): AccountSpace[] {
  const byId = new Map<string, AccountSpace>();
  for (const s of localSpaces) {
    const existing = byId.get(s.id);
    if (!existing || s.updatedAt > existing.updatedAt) {
      byId.set(s.id, cloneSpace(s));
    }
  }

  for (const remote of remoteSpaces) {
    const local = byId.get(remote.id);
    if (!local) {
      byId.set(remote.id, cloneSpace(remote));
      continue;
    }

    if (remote.updatedAt > local.updatedAt) {
      byId.set(remote.id, cloneSpace(remote));
    } else if (remote.updatedAt === local.updatedAt && remote.deletedAt && !local.deletedAt) {
      byId.set(remote.id, cloneSpace(remote));
    }
  }

  return Array.from(byId.values()).sort((a, b) => a.label.localeCompare(b.label));
}

function unionStrings(a: string[], b: string[]): string[] {
  if (b.length === 0) return [...a];
  if (a.length === 0) return [...b];
  const set = new Set(a);
  for (const item of b) set.add(item);
  return Array.from(set);
}

function mergeEntryFields(winner: OtpEntry, loser: OtpEntry): OtpEntry {
  const merged = cloneEntry(winner, winner.secretBase32);
  if (merged.kind === 'hotp') {
    merged.counter = Math.max(winner.counter ?? 0, loser.counter ?? 0);
  }
  // Use winner's allowedDomains and tags when timestamps differ so removals propagate;
  // union only on equal-timestamp concurrent edits.
  if (!merged.deletedAt && winner.updatedAt === loser.updatedAt) {
    merged.allowedDomains = unionStrings(winner.allowedDomains ?? [], loser.allowedDomains ?? []);
    merged.tags = unionStrings(winner.tags ?? [], loser.tags ?? []);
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
    byId.set(entry.id, cloneEntry(entry));
  }

  // Index active local entries by normalized (secretBase32, accountName) to reconcile cross-device duplicates
  const compositeToId = new Map<string, string>();
  for (const entry of byId.values()) {
    if (entry.deletedAt || !entry.secretBase32) continue;
    const key = makeCompositeKey(entry.secretBase32, entry.accountName);
    if (!compositeToId.has(key)) {
      compositeToId.set(key, entry.id);
    }
  }

  for (const rawRemote of remote.entries) {
    const remoteEntry = cloneEntry(rawRemote);
    const existingById = byId.get(remoteEntry.id);

    if (existingById) {
      const prevCompositeKey = existingById.secretBase32
        ? makeCompositeKey(existingById.secretBase32, existingById.accountName)
        : null;

      let nextEntry: OtpEntry;
      if (remoteEntry.updatedAt > existingById.updatedAt) {
        nextEntry = mergeEntryFields(remoteEntry, existingById);
        stats.updatedFromRemote++;
      } else if (
        remoteEntry.updatedAt === existingById.updatedAt &&
        remoteEntry.deletedAt &&
        !existingById.deletedAt
      ) {
        nextEntry = remoteEntry;
        stats.updatedFromRemote++;
      } else {
        nextEntry = mergeEntryFields(existingById, remoteEntry);
        stats.keptLocal++;
      }

      byId.set(remoteEntry.id, nextEntry);

      if (prevCompositeKey && compositeToId.get(prevCompositeKey) === remoteEntry.id) {
        if (nextEntry.deletedAt) {
          compositeToId.delete(prevCompositeKey);
        } else {
          const nextCompositeKey = nextEntry.secretBase32
            ? makeCompositeKey(nextEntry.secretBase32, nextEntry.accountName)
            : null;
          if (nextCompositeKey && nextCompositeKey !== prevCompositeKey) {
            compositeToId.delete(prevCompositeKey);
            compositeToId.set(nextCompositeKey, remoteEntry.id);
          }
        }
      }
      continue;
    }

    const compositeKey = remoteEntry.secretBase32
      ? makeCompositeKey(remoteEntry.secretBase32, remoteEntry.accountName)
      : '';
    const matchingId = compositeKey ? compositeToId.get(compositeKey) : undefined;
    const existingSameSecret = matchingId ? byId.get(matchingId) : undefined;

    if (existingSameSecret && !existingSameSecret.deletedAt) {
      if (remoteEntry.deletedAt) {
        // Tombstone wins only if newer than local entry
        if (remoteEntry.updatedAt > existingSameSecret.updatedAt) {
          byId.set(matchingId!, {
            ...existingSameSecret,
            deletedAt: remoteEntry.deletedAt,
            updatedAt: remoteEntry.updatedAt,
          });
          compositeToId.delete(compositeKey);
          stats.updatedFromRemote++;
        } else {
          stats.deduplicatedBySecret++;
        }
      } else {
        const remoteWins = remoteEntry.updatedAt > existingSameSecret.updatedAt;
        const winner = remoteWins
          ? { ...remoteEntry, id: existingSameSecret.id }
          : existingSameSecret;
        const loser = remoteWins ? existingSameSecret : remoteEntry;
        byId.set(matchingId!, mergeEntryFields(winner, loser));
        stats.deduplicatedBySecret++;
      }
      continue;
    }

    byId.set(remoteEntry.id, remoteEntry);
    if (!remoteEntry.deletedAt && compositeKey) {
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

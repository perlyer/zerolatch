import { describe, expect, it } from 'vitest';
import { mergeVaults } from '../../src/core/sync/vaultMerger';
import type { OtpEntry, VaultPayload } from '../../src/core/types';

function makeEntry(overrides: Partial<OtpEntry> & Pick<OtpEntry, 'id' | 'issuer' | 'accountName' | 'secretBase32'>): OtpEntry {
  return {
    spaceId: 'space-personal',
    kind: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    allowedDomains: [],
    tags: [],
    favorite: false,
    createdAt: 1000,
    updatedAt: 1000,
    ...overrides,
  };
}

describe('Conflict-free Mac <-> PC Vault Merger', () => {
  it('merges concurrently added entries on Mac and Windows without overwriting either', () => {
    const macVault: VaultPayload = {
      spaces: [{ id: 'space-personal', label: 'Личный', colorTag: '#10b981', updatedAt: 1000 }],
      entries: [
        makeEntry({
          id: 'mac-key-1',
          issuer: 'GitHub',
          accountName: 'alex@mac.dev',
          secretBase32: 'JBSWY3DPEHPK3PXP',
          allowedDomains: ['github.com'],
          createdAt: 2000,
          updatedAt: 2000,
        }),
      ],
    };

    const pcVault: VaultPayload = {
      spaces: [{ id: 'space-personal', label: 'Личный', colorTag: '#10b981', updatedAt: 1000 }],
      entries: [
        makeEntry({
          id: 'pc-key-1',
          issuer: 'Cloudflare',
          accountName: 'alex@pc.dev',
          secretBase32: 'GEZDGNBVGY3TQOJQ',
          allowedDomains: ['cloudflare.com'],
          createdAt: 2100,
          updatedAt: 2100,
        }),
      ],
    };

    const { merged, stats } = mergeVaults(macVault, pcVault);
    expect(merged.entries).toHaveLength(2);
    expect(stats.addedFromRemote).toBe(1);
    expect(merged.entries.map((e) => e.issuer)).toEqual(['GitHub', 'Cloudflare']);
  });

  it('picks latest updatedAt, propagates domain/tag edits when timestamps differ, and honors deletedAt tombstones', () => {
    const local: VaultPayload = {
      spaces: [{ id: 's1', label: 'Work', colorTag: '#38bdf8', updatedAt: 1000 }],
      entries: [
        makeEntry({
          id: 'e1',
          spaceId: 's1',
          issuer: 'AWS',
          accountName: 'ops@corp.io',
          secretBase32: 'JBSWY3DPEHPK3PXP',
          allowedDomains: ['aws.amazon.com'],
          tags: ['cloud'],
          updatedAt: 2000,
        }),
        makeEntry({
          id: 'e2',
          spaceId: 's1',
          issuer: 'OldService',
          accountName: 'old@corp.io',
          secretBase32: 'GEZDGNBVGY3TQOJQ',
          updatedAt: 1500,
        }),
      ],
    };

    const remote: VaultPayload = {
      spaces: [{ id: 's1', label: 'Work Team', colorTag: '#38bdf8', updatedAt: 3000 }],
      entries: [
        makeEntry({
          id: 'e1',
          spaceId: 's1',
          issuer: 'AWS Prod',
          accountName: 'ops@corp.io',
          secretBase32: 'JBSWY3DPEHPK3PXP',
          allowedDomains: ['signin.aws.amazon.com'],
          tags: ['prod'],
          updatedAt: 3000,
        }),
        makeEntry({
          id: 'e2',
          spaceId: 's1',
          issuer: 'OldService',
          accountName: 'old@corp.io',
          secretBase32: 'GEZDGNBVGY3TQOJQ',
          updatedAt: 4000,
          deletedAt: 4000,
        }),
      ],
    };

    const { merged } = mergeVaults(local, remote);
    expect(merged.spaces[0]?.label).toBe('Work Team');
    const e1 = merged.entries.find((e) => e.id === 'e1')!;
    expect(e1.issuer).toBe('AWS Prod');
    expect(e1.allowedDomains).toEqual(['signin.aws.amazon.com']);
    expect(e1.tags).toEqual(['prod']);

    const e2 = merged.entries.find((e) => e.id === 'e2')!;
    expect(e2.deletedAt).toBe(4000);
  });

  it('reconciles distinct IDs sharing the same secretBase32 + accountName across devices', () => {
    const local: VaultPayload = {
      spaces: [{ id: 's1', label: 'Personal', colorTag: '#10b981', updatedAt: 1000 }],
      entries: [
        makeEntry({
          id: 'mac-uuid',
          spaceId: 's1',
          issuer: 'GitHub',
          accountName: 'alex@dev.io',
          secretBase32: 'jbsw y3dp ehpk 3pxp',
          allowedDomains: ['github.com'],
          updatedAt: 2000,
        }),
      ],
    };

    const remote: VaultPayload = {
      spaces: [{ id: 's1', label: 'Personal', colorTag: '#10b981', updatedAt: 1000 }],
      entries: [
        makeEntry({
          id: 'win-uuid',
          spaceId: 's1',
          issuer: 'GitHub',
          accountName: 'ALEX@DEV.IO',
          secretBase32: 'JBSWY3DPEHPK3PXP',
          allowedDomains: ['gist.github.com'],
          updatedAt: 2500,
        }),
      ],
    };

    const { merged, stats } = mergeVaults(local, remote);
    expect(merged.entries).toHaveLength(1);
    expect(stats.deduplicatedBySecret).toBe(1);
    expect(merged.entries[0]?.allowedDomains).toEqual(['gist.github.com']);
  });

  it('unions allowedDomains and tags on equal timestamps and propagates removals when newer', () => {
    const tieLocal: VaultPayload = {
      spaces: [{ id: 's1', label: 'Personal', colorTag: '#10b981', updatedAt: 1000 }],
      entries: [
        makeEntry({
          id: 'e1',
          spaceId: 's1',
          issuer: 'GitHub',
          accountName: 'alex@dev.io',
          secretBase32: 'JBSWY3DPEHPK3PXP',
          allowedDomains: ['github.com'],
          tags: ['dev'],
          updatedAt: 2000,
        }),
      ],
    };
    const tieRemote: VaultPayload = {
      spaces: [{ id: 's1', label: 'Personal', colorTag: '#10b981', updatedAt: 1000 }],
      entries: [
        makeEntry({
          id: 'e1',
          spaceId: 's1',
          issuer: 'GitHub',
          accountName: 'alex@dev.io',
          secretBase32: 'JBSWY3DPEHPK3PXP',
          allowedDomains: ['gist.github.com'],
          tags: ['oss'],
          updatedAt: 2000,
        }),
      ],
    };
    const tieResult = mergeVaults(tieLocal, tieRemote);
    expect(tieResult.merged.entries[0]?.allowedDomains).toEqual(['github.com', 'gist.github.com']);
    expect(tieResult.merged.entries[0]?.tags).toEqual(['dev', 'oss']);

    // Removing a domain/tag with a newer updatedAt propagates
    const removedRemote: VaultPayload = {
      spaces: [{ id: 's1', label: 'Personal', colorTag: '#10b981', updatedAt: 1000 }],
      entries: [
        makeEntry({
          id: 'e1',
          spaceId: 's1',
          issuer: 'GitHub',
          accountName: 'alex@dev.io',
          secretBase32: 'JBSWY3DPEHPK3PXP',
          allowedDomains: [],
          tags: [],
          updatedAt: 3000,
        }),
      ],
    };
    const removedResult = mergeVaults(tieLocal, removedRemote);
    expect(removedResult.merged.entries[0]?.allowedDomains).toEqual([]);
    expect(removedResult.merged.entries[0]?.tags).toEqual([]);
  });

  it('does not let tombstoned local entries swallow newly re-added remote entries', () => {
    const local: VaultPayload = {
      spaces: [{ id: 's1', label: 'Personal', colorTag: '#10b981', updatedAt: 1000 }],
      entries: [
        makeEntry({
          id: 'old-deleted-id',
          spaceId: 's1',
          issuer: 'GitHub',
          accountName: 'alex@dev.io',
          secretBase32: 'JBSWY3DPEHPK3PXP',
          createdAt: 1000,
          updatedAt: 2000,
          deletedAt: 2000,
        }),
      ],
    };

    const remote: VaultPayload = {
      spaces: [{ id: 's1', label: 'Personal', colorTag: '#10b981', updatedAt: 1000 }],
      entries: [
        makeEntry({
          id: 'new-readded-id',
          spaceId: 's1',
          issuer: 'GitHub',
          accountName: 'alex@dev.io',
          secretBase32: 'JBSWY3DPEHPK3PXP',
          createdAt: 3000,
          updatedAt: 3000,
        }),
      ],
    };

    const { merged, stats } = mergeVaults(local, remote);
    expect(stats.addedFromRemote).toBe(1);
    const active = merged.entries.filter((e) => !e.deletedAt);
    expect(active).toHaveLength(1);
    expect(active[0]?.id).toBe('new-readded-id');
  });

  it('preserves max HOTP counter and propagates Google Drive disconnect on newer space', () => {
    const local: VaultPayload = {
      spaces: [
        {
          id: 's1',
          label: 'Personal',
          colorTag: '#10b981',
          updatedAt: 1000,
          syncProvider: {
            type: 'google-drive-appdata',
            accountEmailHint: 'alex@gmail.com',
            remoteFileId: 'drive-file-1',
            lastSyncedAt: 1000,
          },
        },
      ],
      entries: [
        makeEntry({
          id: 'hotp-1',
          spaceId: 's1',
          issuer: 'YubiKey',
          accountName: 'admin',
          secretBase32: 'JBSWY3DPEHPK3PXP',
          kind: 'hotp',
          counter: 14,
          updatedAt: 2000,
        }),
      ],
    };

    const remote: VaultPayload = {
      spaces: [
        {
          id: 's1',
          label: 'Personal',
          colorTag: '#10b981',
          updatedAt: 3000,
          // Disconnected Drive on newer device
          syncProvider: undefined,
        },
      ],
      entries: [
        makeEntry({
          id: 'hotp-1',
          spaceId: 's1',
          issuer: 'YubiKey Renamed',
          accountName: 'admin',
          secretBase32: 'JBSWY3DPEHPK3PXP',
          kind: 'hotp',
          counter: 9,
          updatedAt: 3000,
        }),
      ],
    };

    const { merged } = mergeVaults(local, remote);
    expect(merged.spaces[0]?.syncProvider).toBeUndefined();
    expect(merged.entries[0]?.issuer).toBe('YubiKey Renamed');
    expect(merged.entries[0]?.counter).toBe(14);
  });

  it('does not drop newly re-added active remote entry after an earlier remote tombstone on same secret', () => {
    const local: VaultPayload = {
      spaces: [{ id: 's1', label: 'Personal', colorTag: '#10b981', updatedAt: 1000 }],
      entries: [
        makeEntry({
          id: 'old-local-id',
          spaceId: 's1',
          issuer: 'GitHub',
          accountName: 'alex@dev.io',
          secretBase32: 'JBSWY3DPEHPK3PXP',
          createdAt: 1000,
          updatedAt: 1000,
        }),
      ],
    };

    const remote: VaultPayload = {
      spaces: [{ id: 's1', label: 'Personal', colorTag: '#10b981', updatedAt: 1000 }],
      entries: [
        makeEntry({
          id: 'old-remote-tombstone',
          spaceId: 's1',
          issuer: 'GitHub',
          accountName: 'alex@dev.io',
          secretBase32: 'JBSWY3DPEHPK3PXP',
          createdAt: 1000,
          updatedAt: 2000,
          deletedAt: 2000,
        }),
        makeEntry({
          id: 'new-readded-id',
          spaceId: 's1',
          issuer: 'GitHub New',
          accountName: 'alex@dev.io',
          secretBase32: 'JBSWY3DPEHPK3PXP',
          createdAt: 3000,
          updatedAt: 3000,
        }),
      ],
    };

    const { merged } = mergeVaults(local, remote);
    const active = merged.entries.filter((e) => !e.deletedAt);
    expect(active).toHaveLength(1);
    expect(active[0]?.id).toBe('new-readded-id');
    expect(active[0]?.issuer).toBe('GitHub New');
  });

  it('merges large 2,000-entry vaults cleanly in O(N)', () => {
    const localEntries: OtpEntry[] = [];
    const remoteEntries: OtpEntry[] = [];
    for (let i = 0; i < 2000; i++) {
      localEntries.push(
        makeEntry({
          id: `id-${i}`,
          issuer: `Issuer-${i}`,
          accountName: `user${i}@example.com`,
          secretBase32: `JBSWY3DPEHPK${String(i).padStart(4, 'A')}`,
          createdAt: 1000 + i,
          updatedAt: 1000 + i,
        }),
      );
      remoteEntries.push(
        makeEntry({
          id: i % 2 === 0 ? `id-${i}` : `remote-${i}`,
          issuer: `Issuer-${i}`,
          accountName: `user${i}@example.com`,
          secretBase32: `JBSWY3DPEHPK${String(i).padStart(4, 'A')}`,
          createdAt: 1000 + i,
          updatedAt: 2000 + i,
        }),
      );
    }

    const { merged, stats } = mergeVaults(
      { spaces: [], entries: localEntries },
      { spaces: [], entries: remoteEntries },
    );
    expect(merged.entries).toHaveLength(2000);
    expect(stats.updatedFromRemote).toBe(1000);
    expect(stats.deduplicatedBySecret).toBe(1000);
  });
});

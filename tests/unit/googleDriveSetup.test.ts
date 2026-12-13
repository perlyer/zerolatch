import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createVaultEnvelope,
  decryptVaultPayload,
  replacePasswordSlot,
} from '../../src/core/crypto/envelope';
import { KDF_PROFILES } from '../../src/core/crypto/kdf';
import {
  GOOGLE_AUTH_EXPIRED,
  REMOTE_VAULT_PASSPHRASE_REQUIRED,
  connectGoogleAccount,
  downloadRemoteEnvelope,
  extractGoogleClientId,
  findRemoteVaultFile,
  getGoogleRedirectUri,
  syncWithGoogleDriveAppData,
  trySilentGoogleToken,
  uploadRemoteEnvelope,
} from '../../src/core/sync/googleDriveAppData';
import type { AccountSpace, VaultPayload } from '../../src/core/types';

const CLIENT_ID = '1234567890-testclient.apps.googleusercontent.com';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function installChromeMock(
  launchImpl: (opts: { url: string; interactive?: boolean }) => Promise<string>,
  permissionGranted = true,
) {
  vi.stubGlobal('chrome', {
    runtime: { id: 'ext-test-id' },
    permissions: {
      contains: vi.fn(async () => permissionGranted),
    },
    identity: {
      getRedirectURL: vi.fn(() => 'https://ext-test-id.chromiumapp.org/oauth2'),
      launchWebAuthFlow: vi.fn(launchImpl),
    },
  });
}

describe('Google Drive OAuth setup helpers', () => {
  it('extracts client_id cleanly from raw text, quotes, or Google OAuth JSON files', () => {
    expect(
      extractGoogleClientId('  "1234567890-abc123def.apps.googleusercontent.com"  '),
    ).toBe('1234567890-abc123def.apps.googleusercontent.com');

    expect(
      extractGoogleClientId(
        JSON.stringify({
          web: {
            client_id: '9876543210-webxyz.apps.googleusercontent.com',
            project_id: 'zerolatch-sync',
          },
        }),
      ),
    ).toBe('9876543210-webxyz.apps.googleusercontent.com');

    expect(
      extractGoogleClientId(
        JSON.stringify({
          installed: {
            client_id: '555666777-desktop1.apps.googleusercontent.com',
          },
        }),
      ),
    ).toBe('555666777-desktop1.apps.googleusercontent.com');

    expect(
      extractGoogleClientId(
        'Your Client ID is 111222333-inline9.apps.googleusercontent.com (copy it)',
      ),
    ).toBe('111222333-inline9.apps.googleusercontent.com');
  });

  it('builds a deterministic chromiumapp redirect URI fallback', () => {
    expect(getGoogleRedirectUri()).toBe('https://<extension-id>.chromiumapp.org/oauth2');
  });

  it('retries connectGoogleAccount with prompt=select_account on interaction_required and parses query errors', async () => {
    const prompts: string[] = [];
    installChromeMock(async ({ url }) => {
      const parsed = new URL(url);
      const prompt = parsed.searchParams.get('prompt') ?? '';
      const state = parsed.searchParams.get('state') ?? '';
      prompts.push(prompt);
      if (prompt === 'none') {
        return `https://ext-test-id.chromiumapp.org/oauth2?error=interaction_required&error_description=User%20must%20sign%20in&state=${state}`;
      }
      return `https://ext-test-id.chromiumapp.org/oauth2#access_token=tok-123&expires_in=3600&state=${state}`;
    });

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({
        ok: true,
        status: 200,
        json: async () => ({ email: 'Alex@Example.com' }),
      })),
    );

    const record = await connectGoogleAccount(CLIENT_ID, 'alex@example.com');
    expect(prompts).toEqual(['none', 'select_account']);
    expect(record.email).toBe('alex@example.com');
    expect(record.accessToken).toBe('tok-123');

    // Also verifies error_description parsing from query params without retry
    installChromeMock(async ({ url }) => {
      const state = new URL(url).searchParams.get('state') ?? '';
      return `https://ext-test-id.chromiumapp.org/oauth2?error=access_denied&error_description=User%20denied%20access&state=${state}`;
    });
    await expect(connectGoogleAccount(CLIENT_ID)).rejects.toThrow('User denied access');
  });

  it('trySilentGoogleToken uses interactive: false and prompt=none and returns null on failure', async () => {
    const calls: Array<{ interactive?: boolean; prompt: string | null }> = [];
    installChromeMock(async ({ url, interactive }) => {
      const parsed = new URL(url);
      calls.push({ interactive, prompt: parsed.searchParams.get('prompt') });
      const state = parsed.searchParams.get('state') ?? '';
      return `https://ext-test-id.chromiumapp.org/oauth2#access_token=silent-tok&expires_in=3600&state=${state}`;
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({
        ok: true,
        status: 200,
        json: async () => ({ email: 'user@example.com' }),
      })),
    );

    const ok = await trySilentGoogleToken(CLIENT_ID, 'user@example.com');
    expect(calls).toEqual([{ interactive: false, prompt: 'none' }]);
    expect(ok?.accessToken).toBe('silent-tok');

    // On failure (e.g. interaction_required), returns null cleanly without throwing
    installChromeMock(async ({ url }) => {
      const state = new URL(url).searchParams.get('state') ?? '';
      return `https://ext-test-id.chromiumapp.org/oauth2?error=interaction_required&state=${state}`;
    });
    await expect(trySilentGoogleToken(CLIENT_ID, 'user@example.com')).resolves.toBeNull();

    // Missing permission returns null cleanly
    installChromeMock(async () => '', false);
    await expect(trySilentGoogleToken(CLIENT_ID)).resolves.toBeNull();
  });
});

describe('Google Drive AppData sync & error recovery', () => {
  const space: AccountSpace = {
    id: 'space-1',
    label: 'Personal',
    colorTag: '#10b981',
    updatedAt: 1000,
    syncProvider: {
      type: 'google-drive-appdata',
      accountEmailHint: 'alex@example.com',
    },
  };

  const localVault: VaultPayload = {
    spaces: [space],
    entries: [
      {
        id: 'local-1',
        spaceId: 'space-1',
        issuer: 'GitHub',
        accountName: 'alex@github.com',
        secretBase32: 'JBSWY3DPEHPK3PXP',
        kind: 'totp',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        allowedDomains: ['github.com'],
        tags: [],
        favorite: false,
        createdAt: 1000,
        updatedAt: 1000,
      },
    ],
  };

  it('orders findRemoteVaultFile by modifiedTime desc, throws GOOGLE_AUTH_EXPIRED on 401, and guards JSON.parse', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({ files: [{ id: 'newest-file' }] }),
      })
      .mockResolvedValueOnce({ ok: false, status: 401 })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        text: async () => '{corrupted-json',
      });
    vi.stubGlobal('fetch', fetchMock);

    const fileId = await findRemoteVaultFile('tok');
    expect(fileId).toBe('newest-file');
    const listUrl = new URL(String(fetchMock.mock.calls[0]?.[0]));
    expect(listUrl.searchParams.get('orderBy')).toBe('modifiedTime desc');

    await expect(findRemoteVaultFile('expired-tok')).rejects.toThrow(GOOGLE_AUTH_EXPIRED);
    await expect(downloadRemoteEnvelope('tok', 'f1')).rejects.toThrow(/invalid JSON/i);
  });

  it('requires remotePassword on DEK mismatch, adopts remote DEK/slots when supplied, and re-encrypts finalSpaces on new file ID', async () => {
    const remoteVault: VaultPayload = {
      spaces: [space],
      entries: [
        {
          id: 'remote-1',
          spaceId: 'space-1',
          issuer: 'Cloudflare',
          accountName: 'ops@cf.dev',
          secretBase32: 'GEZDGNBVGY3TQOJQ',
          kind: 'totp',
          algorithm: 'SHA256',
          digits: 6,
          period: 30,
          allowedDomains: ['cloudflare.com'],
          tags: [],
          favorite: false,
          createdAt: 2000,
          updatedAt: 2000,
        },
      ],
    };

    const { envelope: localEnv, dek: localDek } = await createVaultEnvelope(
      localVault,
      'local-password',
      KDF_PROFILES['owasp-min'],
    );
    const { envelope: remoteEnv } = await createVaultEnvelope(
      remoteVault,
      'remote-password',
      KDF_PROFILES['owasp-min'],
    );

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/drive/v3/files?')) {
          return { ok: true, status: 200, json: async () => ({ files: [{ id: 'remote-f1' }] }) };
        }
        if (url.includes('alt=media')) {
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify(remoteEnv),
          };
        }
        if (init?.method === 'PATCH') {
          return { ok: true, status: 200, json: async () => ({ id: 'remote-f1' }) };
        }
        return { ok: false, status: 500 };
      }),
    );

    // Without remotePassword -> throws REMOTE_VAULT_PASSPHRASE_REQUIRED
    await expect(
      syncWithGoogleDriveAppData({
        space,
        localVault,
        slots: localEnv.slots,
        dek: localDek,
        accessToken: 'tok',
      }),
    ).rejects.toThrow(REMOTE_VAULT_PASSPHRASE_REQUIRED);

    // With remotePassword -> unlocks remote, merges, adopts DEK & slots, and updates remoteFileId in envelope
    const synced = await syncWithGoogleDriveAppData({
      space,
      localVault,
      slots: localEnv.slots,
      dek: localDek,
      accessToken: 'tok',
      remotePassword: 'remote-password',
    });

    expect(synced.adoptedDek).toBeDefined();
    expect(synced.adoptedSlots).toEqual(remoteEnv.slots);
    expect(synced.mergedVault.entries).toHaveLength(2);
    expect(synced.mergedVault.spaces[0]?.syncProvider?.remoteFileId).toBe('remote-f1');

    // Returned envelope was re-encrypted with finalSpaces containing remoteFileId
    const decryptedEnvelope = await decryptVaultPayload(synced.adoptedDek!, synced.envelope);
    expect(decryptedEnvelope.spaces[0]?.syncProvider?.remoteFileId).toBe('remote-f1');
  });

  it('adopts newer remoteEnvelope.slots and recovers from 404 on PATCH by re-discovering and re-encrypting', async () => {
    const { envelope: localEnv, dek } = await createVaultEnvelope(
      localVault,
      'pass-v1',
      KDF_PROFILES['owasp-min'],
    );
    const rotatedRemoteEnv = await replacePasswordSlot(
      localEnv,
      dek,
      'pass-v2',
      KDF_PROFILES['owasp-min'],
    );
    rotatedRemoteEnv.slotsUpdatedAt = (localEnv.slotsUpdatedAt ?? 0) + 5000;

    const spaceWithStaleId: AccountSpace = {
      ...space,
      syncProvider: {
        ...space.syncProvider!,
        remoteFileId: 'stale-file-id',
      },
    };
    const vaultWithStaleId: VaultPayload = {
      spaces: [spaceWithStaleId],
      entries: localVault.entries,
    };

    const methods: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        methods.push(`${method} ${url}`);

        if (url.includes('/files/stale-file-id?alt=media')) {
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify(rotatedRemoteEnv),
          };
        }
        if (method === 'PATCH' && url.includes('/files/stale-file-id')) {
          return { ok: false, status: 404, text: async () => 'Not found' };
        }
        if (method === 'POST') {
          return { ok: true, status: 200, json: async () => ({ id: 'newly-created-id' }) };
        }
        if (method === 'GET' && url.includes('/drive/v3/files?')) {
          return { ok: true, status: 200, json: async () => ({ files: [] }) };
        }
        return { ok: false, status: 500 };
      }),
    );

    const synced = await syncWithGoogleDriveAppData({
      space: spaceWithStaleId,
      localVault: vaultWithStaleId,
      slots: localEnv.slots,
      dek,
      slotsUpdatedAt: localEnv.slotsUpdatedAt,
      accessToken: 'tok',
    });

    expect(synced.remoteFileId).toBe('newly-created-id');
    expect(synced.adoptedSlots).toEqual(rotatedRemoteEnv.slots);
    expect(synced.envelope.slots).toEqual(rotatedRemoteEnv.slots);
    expect(methods.some((m) => m.startsWith('PATCH'))).toBe(true);
    expect(methods.some((m) => m.startsWith('POST'))).toBe(true);

    const decoded = await decryptVaultPayload(dek, synced.envelope);
    expect(decoded.spaces[0]?.syncProvider?.remoteFileId).toBe('newly-created-id');
  });

  it('retries 429 and 503 responses, validates empty tokens, and enforces download size caps', async () => {
    await expect(findRemoteVaultFile('   ')).rejects.toThrow(GOOGLE_AUTH_EXPIRED);

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        status: 429,
        headers: new Headers({ 'Retry-After': '0' }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 503,
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({ files: [{ id: 'recovered-after-retry' }] }),
      });
    vi.stubGlobal('fetch', fetchMock);

    const fileId = await findRemoteVaultFile('valid-tok');
    expect(fileId).toBe('recovered-after-retry');
    expect(fetchMock).toHaveBeenCalledTimes(3);
    // AbortSignal attached to Drive fetch calls
    expect(fetchMock.mock.calls[0]?.[1]?.signal).toBeDefined();

    // Oversized Content-Length download is rejected before parsing
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-length': String(40 * 1024 * 1024) }),
        text: async () => '{}',
      })),
    );
    await expect(downloadRemoteEnvelope('valid-tok', 'huge-f')).rejects.toThrow(/maximum supported size/i);
  });

  it('uses chunked resumable upload when envelope exceeds multipart threshold', async () => {
    const { envelope } = await createVaultEnvelope(
      localVault,
      'resumable-pass',
      KDF_PROFILES['owasp-min'],
    );
    // Pad ciphertextBase64 > 4 MiB to exercise resumable chunked upload
    const largeEnvelope = {
      ...envelope,
      ciphertextBase64: 'A'.repeat(4_500_000),
    };

    const requests: Array<{ method: string; url: string; contentRange: string | null }> = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        const headers = new Headers(init?.headers);
        requests.push({
          method,
          url,
          contentRange: headers.get('content-range'),
        });

        if (url.includes('uploadType=resumable')) {
          return {
            ok: true,
            status: 200,
            headers: new Headers({ location: 'https://www.googleapis.com/upload/session/abc' }),
          };
        }
        if (method === 'PUT') {
          const isLast = requests.filter((r) => r.method === 'PUT').length >= 5;
          if (!isLast) {
            return {
              ok: false,
              status: 308,
              headers: new Headers(),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({ id: 'resumable-file-id' }),
          };
        }
        return { ok: false, status: 500 };
      }),
    );

    const id = await uploadRemoteEnvelope('valid-tok', largeEnvelope);
    expect(id).toBe('resumable-file-id');
    expect(requests[0]?.url).toContain('uploadType=resumable');
    const puts = requests.filter((r) => r.method === 'PUT');
    expect(puts.length).toBeGreaterThanOrEqual(5);
    expect(puts[0]?.contentRange).toMatch(/^bytes 0-1048575\/\d+$/);
  });
});

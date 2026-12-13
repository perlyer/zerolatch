import { BRAND } from '../../config/brand';
import { bytesToUtf8, utf8ToBytes, wipeBytes } from '../crypto/bytes';
import {
  VaultCorruptedError,
  decryptVaultPayload,
  encryptVaultPayload,
  unlockEnvelopeWithPassword,
} from '../crypto/envelope';
import type {
  AccountSpace,
  EncryptedVaultEnvelope,
  GoogleAccountTokenRecord,
  KeySlot,
  VaultPayload,
} from '../types';
import { type MergeStats, mergeVaults } from './vaultMerger';

const DRIVE_API_BASE = 'https://www.googleapis.com/drive/v3';
const DRIVE_UPLOAD_BASE = 'https://www.googleapis.com/upload/drive/v3';
const USERINFO_URL = 'https://www.googleapis.com/oauth2/v3/userinfo';
const GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';

export const REMOTE_VAULT_PASSPHRASE_REQUIRED = 'REMOTE_VAULT_PASSPHRASE_REQUIRED';
export const GOOGLE_AUTH_EXPIRED = 'GOOGLE_AUTH_EXPIRED';

const DRIVE_TIMEOUT_MS = 15_000;
const DRIVE_TRANSFER_TIMEOUT_MS = 30_000;
const MAX_DRIVE_RETRIES = 2;
const BASE_RETRY_DELAY_MS = 200;
const MAX_RETRY_DELAY_MS = 5_000;
const MAX_REMOTE_ENVELOPE_BYTES = 32 * 1024 * 1024; // 32 MiB safety cap
const MULTIPART_UPLOAD_LIMIT_BYTES = 4 * 1024 * 1024; // Drive multipart limit is 5 MB
const RESUMABLE_CHUNK_SIZE = 1024 * 1024; // 1 MiB (multiple of 256 KiB required by Drive)
const RETRYABLE_STATUSES = new Set([429, 500, 502, 503, 504]);

const SCOPES = [
  'https://www.googleapis.com/auth/drive.appdata',
  'https://www.googleapis.com/auth/userinfo.email',
];

const GOOGLE_CLIENT_ID_PATTERN = /[0-9]+-[a-z0-9_-]+\.apps\.googleusercontent\.com/i;
const INTERACTIVE_RETRY_ERRORS = new Set([
  'interaction_required',
  'login_required',
  'consent_required',
]);

class OAuthFlowError extends Error {
  constructor(
    message: string,
    readonly code?: string,
  ) {
    super(message);
    this.name = 'OAuthFlowError';
  }
}

class DriveNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DriveNotFoundError';
  }
}

function assertAccessToken(accessToken: string): string {
  const clean = typeof accessToken === 'string' ? accessToken.trim() : '';
  if (!clean) {
    throw new Error(GOOGLE_AUTH_EXPIRED);
  }
  return clean;
}

function createTimeoutSignal(timeoutMs: number): { signal: AbortSignal; cleanup: () => void } {
  if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
    return { signal: AbortSignal.timeout(timeoutMs), cleanup: () => {} };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(new Error(`Drive request timed out after ${timeoutMs}ms`));
  }, timeoutMs);
  return {
    signal: controller.signal,
    cleanup: () => clearTimeout(timer),
  };
}

function isTimeoutOrAbortError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const name = (err as { name?: string }).name;
  return name === 'TimeoutError' || name === 'AbortError';
}

function parseRetryAfterMs(res: Response): number | null {
  const raw = res.headers?.get?.('retry-after');
  if (!raw) return null;
  const seconds = Number(raw);
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.min(MAX_RETRY_DELAY_MS, Math.round(seconds * 1000));
  }
  const dateMs = Date.parse(raw);
  if (Number.isFinite(dateMs)) {
    return Math.min(MAX_RETRY_DELAY_MS, Math.max(0, dateMs - Date.now()));
  }
  return null;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchWithRetry(
  url: string,
  init: RequestInit,
  options: { timeoutMs?: number; maxRetries?: number; retryOnTimeout?: boolean } = {},
): Promise<Response> {
  const timeoutMs = options.timeoutMs ?? DRIVE_TIMEOUT_MS;
  const maxRetries = options.maxRetries ?? MAX_DRIVE_RETRIES;
  const retryOnTimeout = options.retryOnTimeout ?? ((init.method ?? 'GET').toUpperCase() !== 'POST');

  let lastError: unknown;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const { signal, cleanup } = createTimeoutSignal(timeoutMs);
    let res: Response;
    try {
      res = await fetch(url, { ...init, signal });
    } catch (err) {
      cleanup();
      lastError = err;
      const isTimeout = isTimeoutOrAbortError(err);
      if (attempt < maxRetries && (!isTimeout || retryOnTimeout)) {
        await sleep(Math.min(MAX_RETRY_DELAY_MS, BASE_RETRY_DELAY_MS * 2 ** attempt));
        continue;
      }
      if (isTimeout) {
        throw new Error(`Google Drive request timed out after ${timeoutMs}ms`);
      }
      throw err instanceof Error ? err : new Error(String(err));
    }
    cleanup();

    if (RETRYABLE_STATUSES.has(res.status) && attempt < maxRetries) {
      await res.body?.cancel?.().catch(() => {});
      const retryAfter = parseRetryAfterMs(res);
      const delayMs =
        retryAfter ?? Math.min(MAX_RETRY_DELAY_MS, BASE_RETRY_DELAY_MS * 2 ** attempt);
      await sleep(delayMs);
      continue;
    }

    return res;
  }

  throw lastError instanceof Error ? lastError : new Error('Google Drive request failed');
}

function computeTokenExpiresAt(expiresInSeconds: number): number {
  const ttlSeconds =
    expiresInSeconds > 60
      ? expiresInSeconds - 60
      : Math.max(1, Math.floor(expiresInSeconds * 0.8));
  return Date.now() + ttlSeconds * 1000;
}

export function extractGoogleClientId(raw: string): string {
  const trimmed = raw.trim().replace(/^["']|["']$/g, '');
  if (!trimmed) return '';

  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as {
        client_id?: string;
        web?: { client_id?: string };
        installed?: { client_id?: string };
      };
      const candidate =
        parsed.web?.client_id ?? parsed.installed?.client_id ?? parsed.client_id ?? '';
      if (candidate.trim()) return candidate.trim();
    } catch {
      // Fall through to regex extraction if pasted JSON snippet is partial
    }
  }

  const matched = trimmed.match(GOOGLE_CLIENT_ID_PATTERN);
  if (matched) return matched[0];

  return trimmed;
}

export function resolveGoogleClientId(configured?: string): string {
  const direct = extractGoogleClientId(configured ?? '');
  if (direct) return direct;

  const envClientId =
    (import.meta as { env?: Record<string, string | undefined> }).env
      ?.VITE_GOOGLE_OAUTH_CLIENT_ID ?? '';
  return extractGoogleClientId(envClientId);
}

export function getGoogleRedirectUri(): string {
  if (typeof chrome !== 'undefined' && typeof chrome.identity?.getRedirectURL === 'function') {
    try {
      return chrome.identity.getRedirectURL('oauth2');
    } catch {
      // Fall back below
    }
  }
  const extId =
    (typeof chrome !== 'undefined' && chrome.runtime?.id) || '<extension-id>';
  return `https://${extId}.chromiumapp.org/oauth2`;
}

async function launchOAuthTokenFlow(options: {
  trimmedClientId: string;
  loginHint?: string;
  interactive: boolean;
  prompt: 'none' | 'select_account';
}): Promise<{ accessToken: string; expiresIn: number }> {
  const redirectUri = chrome.identity.getRedirectURL('oauth2');
  const state = crypto.randomUUID();
  const authUrl = new URL(GOOGLE_AUTH_URL);
  authUrl.searchParams.set('client_id', options.trimmedClientId);
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('response_type', 'token');
  authUrl.searchParams.set('scope', SCOPES.join(' '));
  authUrl.searchParams.set('include_granted_scopes', 'true');
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('prompt', options.prompt);
  if (options.loginHint) {
    authUrl.searchParams.set('login_hint', options.loginHint);
  }

  let responseUrl: string | undefined;
  try {
    responseUrl = await chrome.identity.launchWebAuthFlow({
      url: authUrl.toString(),
      interactive: options.interactive,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/only one web auth flow/i.test(msg)) {
      throw new OAuthFlowError(
        'Another Google sign-in window is still open. Close it and click Connect Drive again.',
      );
    }
    throw err instanceof Error ? err : new Error(msg);
  }

  if (!responseUrl) {
    throw new OAuthFlowError('Google OAuth flow was cancelled');
  }

  let parsedResponse: URL;
  try {
    parsedResponse = new URL(responseUrl);
  } catch {
    throw new OAuthFlowError('Malformed Google OAuth redirect URL');
  }
  const hashParams = new URLSearchParams(parsedResponse.hash.replace(/^#/, ''));
  const queryParams = parsedResponse.searchParams;

  const oauthError = hashParams.get('error') ?? queryParams.get('error');
  const oauthErrorDesc =
    hashParams.get('error_description') ?? queryParams.get('error_description');
  const returnedState = hashParams.get('state') ?? queryParams.get('state');
  const accessToken = hashParams.get('access_token') ?? queryParams.get('access_token');
  const expiresInRaw = hashParams.get('expires_in') ?? queryParams.get('expires_in');

  if (oauthError) {
    if (returnedState && returnedState !== state) {
      throw new OAuthFlowError('OAuth state mismatch');
    }
    throw new OAuthFlowError(
      oauthErrorDesc || oauthError || 'Google OAuth did not return an access token',
      oauthError,
    );
  }

  if (returnedState !== state) {
    throw new OAuthFlowError('OAuth state mismatch');
  }

  if (!accessToken) {
    throw new OAuthFlowError(
      oauthErrorDesc || 'Google OAuth did not return an access token',
    );
  }

  const expiresIn = Number.parseInt(expiresInRaw ?? '3600', 10);
  return {
    accessToken,
    expiresIn: Number.isFinite(expiresIn) && expiresIn > 0 ? expiresIn : 3600,
  };
}

function shouldRetryInteractiveAuth(err: unknown): boolean {
  if (err instanceof OAuthFlowError && err.code) {
    return INTERACTIVE_RETRY_ERRORS.has(err.code.toLowerCase());
  }
  const msg = err instanceof Error ? err.message : String(err);
  return /(interaction_required|login_required|consent_required)/i.test(msg);
}

export async function connectGoogleAccount(
  clientId: string,
  loginHint?: string,
): Promise<GoogleAccountTokenRecord> {
  const trimmedClientId = resolveGoogleClientId(clientId);
  if (!trimmedClientId) {
    throw new Error(
      'Google OAuth Client ID is not configured. Add your Client ID in Options -> Spaces & Sync.',
    );
  }

  if (
    typeof chrome === 'undefined' ||
    typeof chrome.permissions?.contains !== 'function' ||
    typeof chrome.identity?.launchWebAuthFlow !== 'function'
  ) {
    throw new Error('Chrome identity API is not available in this context.');
  }

  const granted = await chrome.permissions.contains({ permissions: ['identity'] });
  if (!granted) {
    throw new Error('Missing "identity" permission. Please grant Google Drive access first.');
  }

  const initialPrompt: 'none' | 'select_account' = loginHint ? 'none' : 'select_account';
  let tokenResult: { accessToken: string; expiresIn: number };
  try {
    tokenResult = await launchOAuthTokenFlow({
      trimmedClientId,
      loginHint,
      interactive: true,
      prompt: initialPrompt,
    });
  } catch (err) {
    if (initialPrompt === 'none' && shouldRetryInteractiveAuth(err)) {
      tokenResult = await launchOAuthTokenFlow({
        trimmedClientId,
        loginHint,
        interactive: true,
        prompt: 'select_account',
      });
    } else {
      throw err;
    }
  }

  const email = await fetchGoogleUserEmail(tokenResult.accessToken);

  return {
    email,
    accessToken: tokenResult.accessToken,
    expiresAt: computeTokenExpiresAt(tokenResult.expiresIn),
  };
}

export async function trySilentGoogleToken(
  clientId: string,
  loginHint?: string,
): Promise<GoogleAccountTokenRecord | null> {
  try {
    const trimmedClientId = resolveGoogleClientId(clientId);
    if (!trimmedClientId) return null;

    if (
      typeof chrome === 'undefined' ||
      typeof chrome.permissions?.contains !== 'function' ||
      typeof chrome.identity?.launchWebAuthFlow !== 'function'
    ) {
      return null;
    }

    const granted = await chrome.permissions.contains({ permissions: ['identity'] });
    if (!granted) return null;

    const tokenResult = await launchOAuthTokenFlow({
      trimmedClientId,
      loginHint,
      interactive: false,
      prompt: 'none',
    });

    const email = await fetchGoogleUserEmail(tokenResult.accessToken);
    return {
      email,
      accessToken: tokenResult.accessToken,
      expiresAt: computeTokenExpiresAt(tokenResult.expiresIn),
    };
  } catch {
    return null;
  }
}

export async function fetchGoogleUserEmail(accessToken: string): Promise<string> {
  const token = assertAccessToken(accessToken);
  const res = await fetchWithRetry(USERINFO_URL, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (res.status === 401) {
    throw new Error(GOOGLE_AUTH_EXPIRED);
  }
  if (!res.ok) {
    throw new Error(`Failed to fetch Google userinfo (${res.status})`);
  }
  const data = (await res.json()) as { email?: string };
  if (!data.email) {
    throw new Error('Google userinfo response missing email');
  }
  return data.email.toLowerCase();
}

export async function findRemoteVaultFile(accessToken: string): Promise<string | null> {
  const token = assertAccessToken(accessToken);
  const escapedName = BRAND.driveVaultFilename.replace(/['\\]/g, '\\$&');
  const url = new URL(`${DRIVE_API_BASE}/files`);
  url.searchParams.set('spaces', 'appDataFolder');
  url.searchParams.set('fields', 'files(id,name,modifiedTime)');
  url.searchParams.set('q', `name='${escapedName}' and trashed=false`);
  url.searchParams.set('orderBy', 'modifiedTime desc');
  url.searchParams.set('pageSize', '5');

  const res = await fetchWithRetry(url.toString(), {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (res.status === 401) {
    throw new Error(GOOGLE_AUTH_EXPIRED);
  }
  if (!res.ok) {
    throw new Error(`Drive appDataFolder list failed (${res.status})`);
  }
  const data = (await res.json()) as { files?: Array<{ id: string }> };
  return data.files?.[0]?.id ?? null;
}

async function readResponseTextBounded(res: Response): Promise<string> {
  const contentLengthRaw = res.headers?.get?.('content-length');
  if (contentLengthRaw) {
    const contentLength = Number(contentLengthRaw);
    if (Number.isFinite(contentLength) && contentLength > MAX_REMOTE_ENVELOPE_BYTES) {
      await res.body?.cancel?.().catch(() => {});
      throw new Error('Remote Drive vault file exceeds maximum supported size');
    }
  }

  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > MAX_REMOTE_ENVELOPE_BYTES) {
            await reader.cancel().catch(() => {});
            throw new Error('Remote Drive vault file exceeds maximum supported size');
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock?.();
    }
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return bytesToUtf8(merged);
  }

  if (typeof res.text === 'function') {
    const rawText = await res.text();
    if (rawText.length > MAX_REMOTE_ENVELOPE_BYTES) {
      throw new Error('Remote Drive vault file exceeds maximum supported size');
    }
    return rawText;
  }

  throw new Error('Drive response body is unreadable');
}

export async function downloadRemoteEnvelope(
  accessToken: string,
  fileId: string,
): Promise<EncryptedVaultEnvelope> {
  const token = assertAccessToken(accessToken);
  if (!fileId || !fileId.trim()) {
    throw new Error('Drive fileId is required');
  }
  const url = `${DRIVE_API_BASE}/files/${encodeURIComponent(fileId)}?alt=media`;
  const res = await fetchWithRetry(
    url,
    {
      headers: { Authorization: `Bearer ${token}` },
    },
    { timeoutMs: DRIVE_TRANSFER_TIMEOUT_MS },
  );
  if (res.status === 401) {
    throw new Error(GOOGLE_AUTH_EXPIRED);
  }
  if (res.status === 404) {
    throw new DriveNotFoundError(`Drive download failed (404) for file ${fileId}`);
  }
  if (!res.ok) {
    throw new Error(`Drive download failed (${res.status})`);
  }

  let parsed: EncryptedVaultEnvelope;
  try {
    if (
      (res.body && typeof res.body.getReader === 'function') ||
      typeof res.text === 'function'
    ) {
      const rawText = await readResponseTextBounded(res);
      parsed = JSON.parse(rawText) as EncryptedVaultEnvelope;
    } else {
      parsed = (await res.json()) as EncryptedVaultEnvelope;
    }
  } catch (err) {
    if (err instanceof Error && /maximum supported size/i.test(err.message)) {
      throw err;
    }
    throw new Error('Remote Drive vault file contains invalid JSON');
  }

  if (
    !parsed ||
    typeof parsed !== 'object' ||
    parsed.version !== 2 ||
    !Array.isArray(parsed.slots) ||
    typeof parsed.ciphertextBase64 !== 'string' ||
    typeof parsed.payloadNonceHex !== 'string' ||
    typeof parsed.updatedAt !== 'number' ||
    !Number.isFinite(parsed.updatedAt)
  ) {
    throw new Error('Remote Drive vault file has invalid EncryptedVaultEnvelope v2 format');
  }
  return parsed;
}

async function uploadResumableEnvelope(
  token: string,
  metadata: { name: string; parents?: string[] },
  envelopeBytes: Uint8Array<ArrayBuffer>,
  existingFileId?: string,
): Promise<string> {
  const initEndpoint = existingFileId
    ? `${DRIVE_UPLOAD_BASE}/files/${encodeURIComponent(existingFileId)}?uploadType=resumable`
    : `${DRIVE_UPLOAD_BASE}/files?uploadType=resumable`;

  const initRes = await fetchWithRetry(
    initEndpoint,
    {
      method: existingFileId ? 'PATCH' : 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json; charset=UTF-8',
        'X-Upload-Content-Type': 'application/json',
        'X-Upload-Content-Length': String(envelopeBytes.byteLength),
      },
      body: JSON.stringify(metadata),
    },
    { timeoutMs: DRIVE_TIMEOUT_MS },
  );

  if (initRes.status === 401) {
    throw new Error(GOOGLE_AUTH_EXPIRED);
  }
  if (initRes.status === 404) {
    const errBody = (await initRes.text?.().catch(() => '')) ?? '';
    throw new DriveNotFoundError(`Drive resumable init failed (404): ${errBody.slice(0, 200)}`);
  }
  if (!initRes.ok) {
    const errBody = (await initRes.text?.().catch(() => '')) ?? '';
    throw new Error(`Drive resumable init failed (${initRes.status}): ${errBody.slice(0, 200)}`);
  }

  const sessionUrl = initRes.headers?.get?.('location');
  if (!sessionUrl) {
    throw new Error('Drive resumable upload missing session Location header');
  }

  const total = envelopeBytes.byteLength;
  let offset = 0;
  while (offset < total) {
    const end = Math.min(total, offset + RESUMABLE_CHUNK_SIZE);
    const chunk = envelopeBytes.slice(offset, end);
    const chunkRes = await fetchWithRetry(
      sessionUrl,
      {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          'Content-Range': `bytes ${offset}-${end - 1}/${total}`,
        },
        body: chunk,
      },
      { timeoutMs: DRIVE_TRANSFER_TIMEOUT_MS, retryOnTimeout: true },
    );

    if (chunkRes.status === 401) {
      throw new Error(GOOGLE_AUTH_EXPIRED);
    }
    if (chunkRes.status === 404) {
      throw new DriveNotFoundError('Drive resumable upload session expired or file not found (404)');
    }
    if (chunkRes.status === 308) {
      const rangeHeader = chunkRes.headers?.get?.('range');
      const match = rangeHeader?.match(/bytes=0-(\d+)/);
      offset = match?.[1] ? Number.parseInt(match[1], 10) + 1 : end;
      continue;
    }
    if (!chunkRes.ok) {
      const errBody = (await chunkRes.text?.().catch(() => '')) ?? '';
      throw new Error(`Drive resumable upload failed (${chunkRes.status}): ${errBody.slice(0, 200)}`);
    }

    const result = (await chunkRes.json()) as { id?: string };
    if (!result?.id) {
      throw new Error('Drive upload response missing file id');
    }
    return result.id;
  }

  throw new Error('Drive resumable upload completed without file id');
}

export async function uploadRemoteEnvelope(
  accessToken: string,
  envelope: EncryptedVaultEnvelope,
  existingFileId?: string,
): Promise<string> {
  const token = assertAccessToken(accessToken);
  const metadata = existingFileId
    ? { name: BRAND.driveVaultFilename }
    : { name: BRAND.driveVaultFilename, parents: ['appDataFolder'] };

  const serializedEnvelope = JSON.stringify(envelope);
  const envelopeBytes = utf8ToBytes(serializedEnvelope);
  if (envelopeBytes.byteLength > MAX_REMOTE_ENVELOPE_BYTES) {
    throw new Error('Vault envelope exceeds maximum Drive upload size');
  }

  if (envelopeBytes.byteLength > MULTIPART_UPLOAD_LIMIT_BYTES) {
    return uploadResumableEnvelope(token, metadata, envelopeBytes, existingFileId);
  }

  const boundary = `zerolatch_${crypto.randomUUID().replace(/-/g, '')}`;
  const multipartBody = [
    `--${boundary}`,
    'Content-Type: application/json; charset=UTF-8',
    '',
    JSON.stringify(metadata),
    `--${boundary}`,
    'Content-Type: application/json',
    '',
    serializedEnvelope,
    `--${boundary}--`,
    '',
  ].join('\r\n');

  const endpoint = existingFileId
    ? `${DRIVE_UPLOAD_BASE}/files/${encodeURIComponent(existingFileId)}?uploadType=multipart`
    : `${DRIVE_UPLOAD_BASE}/files?uploadType=multipart`;

  const res = await fetchWithRetry(
    endpoint,
    {
      method: existingFileId ? 'PATCH' : 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': `multipart/related; boundary=${boundary}`,
      },
      body: multipartBody,
    },
    { timeoutMs: DRIVE_TRANSFER_TIMEOUT_MS },
  );

  if (res.status === 401) {
    throw new Error(GOOGLE_AUTH_EXPIRED);
  }
  if (res.status === 404) {
    const errBody = (await res.text?.().catch(() => '')) ?? '';
    throw new DriveNotFoundError(`Drive upload failed (404): ${errBody.slice(0, 200)}`);
  }
  if (!res.ok) {
    const errBody = (await res.text?.().catch(() => '')) ?? '';
    throw new Error(`Drive upload failed (${res.status}): ${errBody.slice(0, 200)}`);
  }

  const result = (await res.json()) as { id?: string };
  if (!result?.id) {
    throw new Error('Drive upload response missing file id');
  }
  return result.id;
}

export async function syncWithGoogleDriveAppData(options: {
  space: AccountSpace;
  localVault: VaultPayload;
  slots: KeySlot[];
  dek: Uint8Array;
  accessToken: string;
  remotePassword?: string;
  slotsUpdatedAt?: number;
}): Promise<{
  envelope: EncryptedVaultEnvelope;
  newEnvelope: EncryptedVaultEnvelope;
  mergedVault: VaultPayload;
  remoteFileId: string;
  syncedAt: number;
  stats: MergeStats;
  adoptedDek?: Uint8Array<ArrayBuffer>;
  adoptedSlots?: KeySlot[];
}> {
  const token = assertAccessToken(options.accessToken);
  let existingFileId: string | null =
    options.space.syncProvider?.remoteFileId ?? (await findRemoteVaultFile(token));
  let remoteEnvelope: EncryptedVaultEnvelope | null = null;

  if (existingFileId) {
    try {
      remoteEnvelope = await downloadRemoteEnvelope(token, existingFileId);
    } catch (err) {
      if (err instanceof DriveNotFoundError && options.space.syncProvider?.remoteFileId) {
        existingFileId = await findRemoteVaultFile(token);
        if (existingFileId) {
          remoteEnvelope = await downloadRemoteEnvelope(token, existingFileId);
        }
      } else {
        throw err;
      }
    }
  }

  let workingVault = options.localVault;
  let activeDek: Uint8Array = options.dek;
  let activeSlots: KeySlot[] = options.slots;
  let effectiveSlotsUpdatedAt = options.slotsUpdatedAt;
  let adoptedDek: Uint8Array<ArrayBuffer> | undefined;
  let adoptedSlots: KeySlot[] | undefined;

  let stats: MergeStats = {
    addedFromRemote: 0,
    updatedFromRemote: 0,
    keptLocal: options.localVault.entries.length,
    deduplicatedBySecret: 0,
  };

  try {
    if (remoteEnvelope) {
      let remotePayload: VaultPayload;
      try {
        remotePayload = await decryptVaultPayload(options.dek, remoteEnvelope);
        if (
          (remoteEnvelope.slotsUpdatedAt ?? 0) > (options.slotsUpdatedAt ?? 0) &&
          remoteEnvelope.slots.some((s) => s.type === 'argon2id-password')
        ) {
          activeSlots = remoteEnvelope.slots;
          adoptedSlots = remoteEnvelope.slots;
          effectiveSlotsUpdatedAt = remoteEnvelope.slotsUpdatedAt;
        }
      } catch (err) {
        if (
          err instanceof VaultCorruptedError &&
          /not valid JSON|missing spaces or entries|not an object/i.test(err.message)
        ) {
          throw err;
        }
        if (!options.remotePassword) {
          throw new Error(REMOTE_VAULT_PASSPHRASE_REQUIRED);
        }
        const unlocked = await unlockEnvelopeWithPassword(remoteEnvelope, options.remotePassword);
        remotePayload = unlocked.payload;
        activeDek = unlocked.dek;
        adoptedDek = unlocked.dek;
        activeSlots = remoteEnvelope.slots;
        adoptedSlots = remoteEnvelope.slots;
        effectiveSlotsUpdatedAt = remoteEnvelope.slotsUpdatedAt ?? options.slotsUpdatedAt;
      }

      const mergedResult = mergeVaults(options.localVault, remotePayload);
      workingVault = mergedResult.merged;
      stats = mergedResult.stats;
    }

    const syncedAt = Date.now();
    const updatedSpaces = workingVault.spaces.map((s) =>
      s.id === options.space.id && s.syncProvider
        ? {
            ...s,
            syncProvider: {
              ...s.syncProvider,
              remoteFileId: existingFileId ?? s.syncProvider.remoteFileId,
              lastSyncedAt: syncedAt,
            },
          }
        : s,
    );

    const finalVault: VaultPayload = {
      spaces: updatedSpaces,
      entries: workingVault.entries,
    };

    // Fresh 96-bit CSPRNG nonce generated inside encryptVaultPayload
    let newEnvelope = await encryptVaultPayload(
      activeDek,
      finalVault,
      activeSlots,
      syncedAt,
      effectiveSlotsUpdatedAt,
    );

    let uploadedFileId: string;
    try {
      uploadedFileId = await uploadRemoteEnvelope(
        token,
        newEnvelope,
        existingFileId ?? undefined,
      );
    } catch (err) {
      if (err instanceof DriveNotFoundError && existingFileId) {
        existingFileId = null;
        const rediscoveredId = await findRemoteVaultFile(token);
        uploadedFileId = await uploadRemoteEnvelope(
          token,
          newEnvelope,
          rediscoveredId ?? undefined,
        );
      } else {
        throw err;
      }
    }

    const finalSpaces = finalVault.spaces.map((s) =>
      s.id === options.space.id && s.syncProvider
        ? {
            ...s,
            syncProvider: {
              ...s.syncProvider,
              remoteFileId: uploadedFileId,
              lastSyncedAt: syncedAt,
            },
          }
        : s,
    );

    const mergedVault: VaultPayload = {
      spaces: finalSpaces,
      entries: finalVault.entries,
    };

    if (uploadedFileId !== existingFileId) {
      newEnvelope = await encryptVaultPayload(
        activeDek,
        mergedVault,
        activeSlots,
        syncedAt,
        effectiveSlotsUpdatedAt,
      );
    }

    return {
      envelope: newEnvelope,
      newEnvelope,
      mergedVault,
      remoteFileId: uploadedFileId,
      syncedAt,
      stats,
      ...(adoptedDek ? { adoptedDek } : {}),
      ...(adoptedSlots ? { adoptedSlots } : {}),
    };
  } catch (err) {
    if (adoptedDek) {
      wipeBytes(adoptedDek);
    }
    throw err;
  }
}

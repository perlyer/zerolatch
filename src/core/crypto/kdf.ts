import { argon2id } from '@noble/hashes/argon2.js';
import { scrypt } from '@noble/hashes/scrypt.js';
import type { KdfProfileName } from '../types';
import type { KdfWorkerRequest, KdfWorkerResponse } from './kdf.worker';
import { utf8ToBytes, wipeBytes } from './bytes';

export interface Argon2idParams {
  m: number;
  t: number;
  p: number;
}

export interface ScryptParams {
  N: number;
  r: number;
  p: number;
  dkLen?: number;
}

export const KDF_PROFILES: Record<KdfProfileName, Argon2idParams> = {
  'owasp-min': { m: 19456, t: 2, p: 1 },
  balanced: { m: 32768, t: 3, p: 1 },
  standard: { m: 65536, t: 3, p: 1 },
};

const WORKER_IDLE_TIMEOUT_MS = 30_000;
const MAX_ARGON2_M = 1_048_576; // 1 GiB max
const MAX_SCRYPT_N = 1_048_576; // 2^20 max

let workerInstance: Worker | null = null;
let idleTimer: ReturnType<typeof setTimeout> | null = null;
let nextRequestId = 1;
const pendingRequests = new Map<
  number,
  { resolve: (key: Uint8Array<ArrayBuffer>) => void; reject: (err: Error) => void }
>();

function clearIdleTimer(): void {
  if (idleTimer !== null) {
    clearTimeout(idleTimer);
    idleTimer = null;
  }
}

export function terminateKdfWorker(): void {
  clearIdleTimer();
  const w = workerInstance;
  workerInstance = null;
  if (w && typeof w.terminate === 'function') {
    try {
      w.terminate();
    } catch {
      // Ignore worker termination errors
    }
  }
}

function scheduleIdleCleanup(): void {
  clearIdleTimer();
  if (pendingRequests.size > 0 || !workerInstance) return;
  idleTimer = setTimeout(() => {
    idleTimer = null;
    if (pendingRequests.size === 0) {
      terminateKdfWorker();
    }
  }, WORKER_IDLE_TIMEOUT_MS);
  if (typeof idleTimer === 'object' && idleTimer !== null && 'unref' in idleTimer) {
    (idleTimer as { unref: () => void }).unref();
  }
}

function failAllPendingAndResetWorker(err: Error): void {
  for (const pending of pendingRequests.values()) {
    pending.reject(err);
  }
  pendingRequests.clear();
  terminateKdfWorker();
}

function getKdfWorker(): Worker | null {
  if (typeof Worker === 'undefined') return null;
  if (workerInstance) return workerInstance;

  try {
    workerInstance = new Worker(new URL('./kdf.worker.ts', import.meta.url), {
      type: 'module',
    });
    workerInstance.addEventListener('message', (event: MessageEvent<KdfWorkerResponse>) => {
      const resp = event.data;
      if (!resp || typeof resp.id !== 'number') return;
      const pending = pendingRequests.get(resp.id);
      if (!pending) return;
      pendingRequests.delete(resp.id);
      scheduleIdleCleanup();
      if (resp.ok) {
        const out = new Uint8Array(new ArrayBuffer(resp.key.byteLength));
        out.set(resp.key);
        wipeBytes(resp.key);
        pending.resolve(out);
      } else {
        pending.reject(new Error(resp.error));
      }
    });
    workerInstance.addEventListener('error', (err) => {
      failAllPendingAndResetWorker(new Error(err.message || 'KDF worker failed'));
    });
    workerInstance.addEventListener('messageerror', () => {
      failAllPendingAndResetWorker(new Error('KDF worker message deserialization failed'));
    });
    return workerInstance;
  } catch {
    workerInstance = null;
    return null;
  }
}

async function runInWorkerOrDirect(
  reqBuilder: (id: number) => KdfWorkerRequest,
  directFallback: () => Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const worker = getKdfWorker();
  if (!worker) {
    const raw = directFallback();
    try {
      const copy = new Uint8Array(new ArrayBuffer(raw.byteLength));
      copy.set(raw);
      return copy;
    } finally {
      wipeBytes(raw);
    }
  }

  clearIdleTimer();
  const id = nextRequestId++;
  const req = reqBuilder(id);
  return new Promise<Uint8Array<ArrayBuffer>>((resolve, reject) => {
    pendingRequests.set(id, { resolve, reject });
    try {
      worker.postMessage(req);
    } catch (err) {
      pendingRequests.delete(id);
      scheduleIdleCleanup();
      reject(err instanceof Error ? err : new Error('KDF worker postMessage failed'));
    }
  });
}

function validateArgon2idInput(
  password: string,
  salt: Uint8Array,
  params: Argon2idParams,
  dkLen: number,
): void {
  if (typeof password !== 'string') {
    throw new TypeError('Argon2id password must be a string');
  }
  if (!(salt instanceof Uint8Array) || salt.byteLength === 0) {
    throw new Error('Argon2id salt must be a non-empty Uint8Array');
  }
  if (
    !params ||
    !Number.isInteger(params.p) ||
    params.p < 1 ||
    params.p > 16 ||
    !Number.isInteger(params.t) ||
    params.t < 1 ||
    params.t > 64 ||
    !Number.isInteger(params.m) ||
    params.m < 8 * params.p ||
    params.m > MAX_ARGON2_M
  ) {
    throw new RangeError('Invalid Argon2id parameters');
  }
  if (!Number.isInteger(dkLen) || dkLen < 1 || dkLen > 1024) {
    throw new RangeError('Invalid Argon2id dkLen');
  }
}

function validateScryptInput(
  password: string | Uint8Array,
  salt: Uint8Array,
  params: ScryptParams,
  dkLen: number,
): void {
  if (typeof password !== 'string' && !(password instanceof Uint8Array)) {
    throw new TypeError('scrypt password must be a string or Uint8Array');
  }
  if (!(salt instanceof Uint8Array) || salt.byteLength === 0) {
    throw new Error('scrypt salt must be a non-empty Uint8Array');
  }
  if (
    !params ||
    !Number.isInteger(params.N) ||
    params.N < 2 ||
    params.N > MAX_SCRYPT_N ||
    (params.N & (params.N - 1)) !== 0 ||
    !Number.isInteger(params.r) ||
    params.r < 1 ||
    params.r > 64 ||
    !Number.isInteger(params.p) ||
    params.p < 1 ||
    params.p > 16
  ) {
    throw new RangeError('Invalid scrypt parameters');
  }
  if (!Number.isInteger(dkLen) || dkLen < 1 || dkLen > 1024) {
    throw new RangeError('Invalid scrypt dkLen');
  }
}

export async function deriveArgon2id(
  password: string,
  salt: Uint8Array,
  params: Argon2idParams,
  dkLen = 32,
): Promise<Uint8Array<ArrayBuffer>> {
  validateArgon2idInput(password, salt, params, dkLen);
  const passwordBytes = utf8ToBytes(password);
  try {
    return await runInWorkerOrDirect(
      (id) => ({
        id,
        op: 'argon2id',
        passwordBytes,
        salt,
        m: params.m,
        t: params.t,
        p: params.p,
        dkLen,
      }),
      () => argon2id(passwordBytes, salt, { m: params.m, t: params.t, p: params.p, dkLen }),
    );
  } finally {
    wipeBytes(passwordBytes);
  }
}

export async function deriveScrypt(
  password: string | Uint8Array,
  salt: Uint8Array,
  params: ScryptParams,
): Promise<Uint8Array<ArrayBuffer>> {
  const dkLen = params.dkLen ?? 32;
  validateScryptInput(password, salt, params, dkLen);
  const ownsPasswordBytes = typeof password === 'string';
  const passwordBytes = ownsPasswordBytes ? utf8ToBytes(password) : password;
  try {
    return await runInWorkerOrDirect(
      (id) => ({
        id,
        op: 'scrypt',
        passwordBytes,
        salt,
        N: params.N,
        r: params.r,
        p: params.p,
        dkLen,
      }),
      () => scrypt(passwordBytes, salt, { N: params.N, r: params.r, p: params.p, dkLen }),
    );
  } finally {
    if (ownsPasswordBytes) {
      wipeBytes(passwordBytes);
    }
  }
}

async function withStrictBuffer<T>(
  bytes: Uint8Array,
  fn: (buf: Uint8Array<ArrayBuffer>) => Promise<T>,
): Promise<T> {
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return fn(bytes as Uint8Array<ArrayBuffer>);
  }
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  try {
    return await fn(copy);
  } finally {
    wipeBytes(copy);
  }
}

export async function deriveWebAuthnKek(
  prfOutput: Uint8Array,
  prfSalt: Uint8Array,
  hkdfInfo: string,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!(prfOutput instanceof Uint8Array) || prfOutput.byteLength === 0) {
    throw new Error('WebAuthn PRF output must be a non-empty Uint8Array');
  }
  if (!(prfSalt instanceof Uint8Array) || prfSalt.byteLength === 0) {
    throw new Error('WebAuthn PRF salt must be a non-empty Uint8Array');
  }
  if (typeof hkdfInfo !== 'string' || hkdfInfo.length === 0) {
    throw new Error('WebAuthn HKDF info must be a non-empty string');
  }

  const baseKey = await withStrictBuffer(prfOutput, (prfBuf) =>
    globalThis.crypto.subtle.importKey('raw', prfBuf, 'HKDF', false, ['deriveBits']),
  );

  const infoBytes = utf8ToBytes(hkdfInfo);
  try {
    const bits = await withStrictBuffer(prfSalt, (saltBuf) =>
      globalThis.crypto.subtle.deriveBits(
        {
          name: 'HKDF',
          hash: 'SHA-256',
          salt: saltBuf,
          info: infoBytes,
        },
        baseKey,
        256,
      ),
    );
    return new Uint8Array(bits);
  } finally {
    wipeBytes(infoBytes);
  }
}

export async function calibrateArgon2id(): Promise<KdfProfileName> {
  const salt = new Uint8Array(16);
  const start = performance.now();
  const probe = await deriveArgon2id('zerolatch-calibration-probe', salt, KDF_PROFILES['owasp-min'], 32);
  wipeBytes(probe);
  const elapsedMs = performance.now() - start;

  if (elapsedMs < 180) return 'standard';
  if (elapsedMs < 450) return 'balanced';
  return 'owasp-min';
}

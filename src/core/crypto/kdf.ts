import { argon2id } from '@noble/hashes/argon2.js';
import { scrypt } from '@noble/hashes/scrypt.js';
import type { KdfProfileName } from '../types';
import type { KdfWorkerRequest, KdfWorkerResponse } from './kdf.worker';
import { toArrayBuffer, utf8ToBytes } from './bytes';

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

let workerInstance: Worker | null = null;
let nextRequestId = 1;
const pendingRequests = new Map<
  number,
  { resolve: (key: Uint8Array<ArrayBuffer>) => void; reject: (err: Error) => void }
>();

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
      if (resp.ok) {
        const out = new Uint8Array(new ArrayBuffer(resp.key.byteLength));
        out.set(resp.key);
        pending.resolve(out);
      } else {
        pending.reject(new Error(resp.error));
      }
    });
    workerInstance.addEventListener('error', (err) => {
      for (const pending of pendingRequests.values()) {
        pending.reject(new Error(err.message || 'KDF worker failed'));
      }
      pendingRequests.clear();
      workerInstance = null;
    });
    workerInstance.addEventListener('messageerror', () => {
      for (const pending of pendingRequests.values()) {
        pending.reject(new Error('KDF worker message deserialization failed'));
      }
      pendingRequests.clear();
      workerInstance = null;
    });
    return workerInstance;
  } catch {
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
    const copy = new Uint8Array(new ArrayBuffer(raw.byteLength));
    copy.set(raw);
    return copy;
  }

  const id = nextRequestId++;
  const req = reqBuilder(id);
  return new Promise<Uint8Array<ArrayBuffer>>((resolve, reject) => {
    pendingRequests.set(id, { resolve, reject });
    try {
      worker.postMessage(req);
    } catch (err) {
      pendingRequests.delete(id);
      reject(err instanceof Error ? err : new Error('KDF worker postMessage failed'));
    }
  });
}

export async function deriveArgon2id(
  password: string,
  salt: Uint8Array,
  params: Argon2idParams,
  dkLen = 32,
): Promise<Uint8Array<ArrayBuffer>> {
  const passwordBytes = utf8ToBytes(password);
  return runInWorkerOrDirect(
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
}

export async function deriveScrypt(
  password: string | Uint8Array,
  salt: Uint8Array,
  params: ScryptParams,
): Promise<Uint8Array<ArrayBuffer>> {
  const passwordBytes = typeof password === 'string' ? utf8ToBytes(password) : password;
  const dkLen = params.dkLen ?? 32;
  return runInWorkerOrDirect(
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
}

export async function deriveWebAuthnKek(
  prfOutput: Uint8Array,
  prfSalt: Uint8Array,
  hkdfInfo: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const baseKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(prfOutput),
    'HKDF',
    false,
    ['deriveBits'],
  );

  const bits = await globalThis.crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toArrayBuffer(prfSalt),
      info: toArrayBuffer(utf8ToBytes(hkdfInfo)),
    },
    baseKey,
    256,
  );

  return new Uint8Array(bits);
}

export async function calibrateArgon2id(): Promise<KdfProfileName> {
  const salt = new Uint8Array(16);
  const start = performance.now();
  await deriveArgon2id('zerolatch-calibration-probe', salt, KDF_PROFILES['owasp-min'], 32);
  const elapsedMs = performance.now() - start;

  if (elapsedMs < 180) return 'standard';
  if (elapsedMs < 450) return 'balanced';
  return 'owasp-min';
}

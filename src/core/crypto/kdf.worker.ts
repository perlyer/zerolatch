import { argon2id } from '@noble/hashes/argon2.js';
import { scrypt } from '@noble/hashes/scrypt.js';

export type KdfWorkerRequest =
  | {
      id: number;
      op: 'argon2id';
      passwordBytes: Uint8Array;
      salt: Uint8Array;
      m: number;
      t: number;
      p: number;
      dkLen: number;
    }
  | {
      id: number;
      op: 'scrypt';
      passwordBytes: Uint8Array;
      salt: Uint8Array;
      N: number;
      r: number;
      p: number;
      dkLen: number;
    };

export type KdfWorkerResponse =
  | { id: number; ok: true; key: Uint8Array }
  | { id: number; ok: false; error: string };

self.addEventListener('message', (event: MessageEvent<KdfWorkerRequest>) => {
  const req = event.data;
  if (!req || typeof req.id !== 'number') return;

  let derived: Uint8Array | null = null;
  try {
    if (req.op === 'argon2id') {
      derived = argon2id(req.passwordBytes, req.salt, {
        m: req.m,
        t: req.t,
        p: req.p,
        dkLen: req.dkLen,
      });
    } else if (req.op === 'scrypt') {
      derived = scrypt(req.passwordBytes, req.salt, {
        N: req.N,
        r: req.r,
        p: req.p,
        dkLen: req.dkLen,
      });
    } else {
      throw new Error('Unsupported KDF operation');
    }
    const copy = new Uint8Array(new ArrayBuffer(derived.byteLength));
    copy.set(derived);
    const resp: KdfWorkerResponse = { id: req.id, ok: true, key: copy };
    (self as unknown as Worker).postMessage(resp, [copy.buffer]);
  } catch (err) {
    const resp: KdfWorkerResponse = {
      id: req.id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
    (self as unknown as Worker).postMessage(resp);
  } finally {
    if (derived) derived.fill(0);
    if (req.passwordBytes instanceof Uint8Array) req.passwordBytes.fill(0);
  }
});

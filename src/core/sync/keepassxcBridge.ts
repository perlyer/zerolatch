import { hsalsa, xsalsa20poly1305 } from '@noble/ciphers/salsa.js';
import { BRAND } from '../../config/brand';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  randomBytes,
  utf8ToBytes,
  wipeBytes,
} from '../crypto/bytes';

// --- Pure TypeScript RFC 7748 X25519 scalar multiplication ---
const P = (1n << 255n) - 19n;
const A24 = 121665n;

function modP(a: bigint): bigint {
  const r = a % P;
  return r >= 0n ? r : r + P;
}

function powP(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = modP(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return result;
}

function invP(a: bigint): bigint {
  return powP(a, P - 2n);
}

function decodeLittleEndian256(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = 0; i < 32; i++) {
    n |= BigInt(bytes[i] ?? 0) << BigInt(i * 8);
  }
  return n;
}

function encodeLittleEndian256(n: bigint): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(32));
  let v = modP(n);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function clampScalar(k: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(32));
  out.set(k.subarray(0, 32));
  out[0] = (out[0] ?? 0) & 248;
  out[31] = (out[31] ?? 0) & 127;
  out[31] = (out[31] ?? 0) | 64;
  return out;
}

export function x25519(scalarBytes: Uint8Array, uBytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (scalarBytes.byteLength !== 32 || uBytes.byteLength !== 32) {
    throw new Error('X25519 keys must be 32 bytes');
  }
  const clamped = clampScalar(scalarBytes);
  const uCopy = new Uint8Array(32);
  try {
    const k = decodeLittleEndian256(clamped);

    uCopy.set(uBytes.subarray(0, 32));
    uCopy[31] = (uCopy[31] ?? 0) & 127;
    const u = decodeLittleEndian256(uCopy);

    let x1 = u;
    let x2 = 1n;
    let z2 = 0n;
    let x3 = u;
    let z3 = 1n;
    let swap = 0n;

    for (let t = 254; t >= 0; t--) {
      const kt = (k >> BigInt(t)) & 1n;
      swap ^= kt;
      if (swap) {
        [x2, x3] = [x3, x2];
        [z2, z3] = [z3, z2];
      }
      swap = kt;

      const A = modP(x2 + z2);
      const AA = modP(A * A);
      const B = modP(x2 - z2);
      const BB = modP(B * B);
      const E = modP(AA - BB);
      const C = modP(x3 + z3);
      const D = modP(x3 - z3);
      const DA = modP(D * A);
      const CB = modP(C * B);
      x3 = modP((DA + CB) * (DA + CB));
      z3 = modP(x1 * modP((DA - CB) * (DA - CB)));
      x2 = modP(AA * BB);
      z2 = modP(E * modP(AA + A24 * E));
    }

    if (swap) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }

    return encodeLittleEndian256(modP(x2 * invP(z2)));
  } finally {
    wipeBytes(clamped);
    wipeBytes(uCopy);
  }
}

const X25519_BASEPOINT = (() => {
  const b = new Uint8Array(new ArrayBuffer(32));
  b[0] = 9;
  return b;
})();

export function generateBoxKeyPair(): {
  publicKey: Uint8Array<ArrayBuffer>;
  secretKey: Uint8Array<ArrayBuffer>;
} {
  const secretKey = randomBytes(32);
  const publicKey = x25519(secretKey, X25519_BASEPOINT);
  return { publicKey, secretKey };
}

// "expand 32-byte k" in little-endian Uint32 words for HSalsa20
const NACL_SIGMA = new Uint32Array([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
const ZERO_NONCE_16 = new Uint32Array(4);

function bytesToUint32LE(bytes: Uint8Array): Uint32Array {
  const words = new Uint32Array(bytes.byteLength / 4);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let i = 0; i < words.length; i++) {
    words[i] = view.getUint32(i * 4, true);
  }
  return words;
}

function uint32LEToBytes(words: Uint32Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(words.length * 4));
  const view = new DataView(out.buffer);
  for (let i = 0; i < words.length; i++) {
    view.setUint32(i * 4, words[i]!, true);
  }
  return out;
}

export function naclBoxBeforeNm(
  theirPublicKey: Uint8Array,
  mySecretKey: Uint8Array,
): Uint8Array<ArrayBuffer> {
  const shared = x25519(mySecretKey, theirPublicKey);
  const sharedWords = bytesToUint32LE(shared);
  const outWords = new Uint32Array(8);
  try {
    hsalsa(NACL_SIGMA, sharedWords, ZERO_NONCE_16, outWords);
    return uint32LEToBytes(outWords);
  } finally {
    wipeBytes(shared);
    sharedWords.fill(0);
    outWords.fill(0);
  }
}

export function naclBoxSeal(
  plaintext: Uint8Array,
  nonce24: Uint8Array,
  theirPublicKey: Uint8Array,
  mySecretKey: Uint8Array,
): Uint8Array<ArrayBuffer> {
  if (nonce24.byteLength !== 24) {
    throw new Error('NaCl crypto_box nonce must be 24 bytes');
  }
  const k = naclBoxBeforeNm(theirPublicKey, mySecretKey);
  try {
    const sealed = xsalsa20poly1305(k, nonce24).encrypt(plaintext);
    const out = new Uint8Array(new ArrayBuffer(sealed.byteLength));
    out.set(sealed);
    return out;
  } finally {
    wipeBytes(k);
  }
}

export function naclBoxOpen(
  ciphertext: Uint8Array,
  nonce24: Uint8Array,
  theirPublicKey: Uint8Array,
  mySecretKey: Uint8Array,
): Uint8Array<ArrayBuffer> {
  if (nonce24.byteLength !== 24) {
    throw new Error('NaCl crypto_box nonce must be 24 bytes');
  }
  const k = naclBoxBeforeNm(theirPublicKey, mySecretKey);
  try {
    const opened = xsalsa20poly1305(k, nonce24).decrypt(ciphertext);
    const out = new Uint8Array(new ArrayBuffer(opened.byteLength));
    out.set(opened);
    return out;
  } finally {
    wipeBytes(k);
  }
}

// --- KeePassXC Browser Native Messaging Client ---

interface NativeEnvelopeResponse {
  action?: string;
  message?: string;
  nonce?: string;
  publicKey?: string;
  error?: string;
  errorCode?: string;
  id?: string;
  hash?: string;
  totp?: string;
  entries?: Array<{ login?: string; name?: string; uuid?: string }>;
}

export class KeePassXcBridgeClient {
  private port: chrome.runtime.Port | null = null;
  private clientId: string;
  private clientPubKey: Uint8Array<ArrayBuffer>;
  private clientSecKey: Uint8Array<ArrayBuffer>;
  private serverPubKey: Uint8Array<ArrayBuffer> | null = null;
  private associatedId: string | null = null;
  private pending = new Map<
    string,
    { resolve: (v: NativeEnvelopeResponse) => void; reject: (e: Error) => void }
  >();

  constructor(existingKeyPair?: { id: string; publicKeyBase64: string; secretKeyBase64: string }) {
    if (existingKeyPair) {
      this.clientId = existingKeyPair.id;
      this.clientPubKey = base64ToBytes(existingKeyPair.publicKeyBase64);
      this.clientSecKey = base64ToBytes(existingKeyPair.secretKeyBase64);
    } else {
      const pair = generateBoxKeyPair();
      this.clientId = bytesToBase64(randomBytes(16));
      this.clientPubKey = pair.publicKey;
      this.clientSecKey = pair.secretKey;
    }
  }

  exportKeyPair(): { id: string; publicKeyBase64: string; secretKeyBase64: string } {
    return {
      id: this.clientId,
      publicKeyBase64: bytesToBase64(this.clientPubKey),
      secretKeyBase64: bytesToBase64(this.clientSecKey),
    };
  }

  private async ensureConnected(): Promise<chrome.runtime.Port> {
    if (this.port && this.serverPubKey) {
      return this.port;
    }

    const granted = await chrome.permissions.contains({ permissions: ['nativeMessaging'] });
    if (!granted) {
      throw new Error('Missing "nativeMessaging" permission for KeePassXC bridge');
    }

    this.port = chrome.runtime.connectNative(BRAND.keepassxcNativeHost);
    this.port.onMessage.addListener((rawMsg: unknown) => {
      const msg = rawMsg as NativeEnvelopeResponse;
      const actionKey = msg.action ?? '';
      const handler = this.pending.get(actionKey);
      if (handler) {
        this.pending.delete(actionKey);
        handler.resolve(msg);
      }
    });
    this.port.onDisconnect.addListener(() => {
      const errMsg = chrome.runtime.lastError?.message || 'KeePassXC native host disconnected';
      for (const h of this.pending.values()) {
        h.reject(new Error(errMsg));
      }
      this.pending.clear();
      this.port = null;
      this.serverPubKey = null;
    });

    const nonce = randomBytes(24);
    const resp = await this.sendRaw('change-public-key', {
      action: 'change-public-key',
      publicKey: bytesToBase64(this.clientPubKey),
      nonce: bytesToBase64(nonce),
      clientID: this.clientId,
    });

    if (!resp.publicKey) {
      throw new Error(resp.error || 'KeePassXC did not return server publicKey');
    }
    this.serverPubKey = base64ToBytes(resp.publicKey);
    return this.port;
  }

  private sendRaw(action: string, payload: Record<string, unknown>): Promise<NativeEnvelopeResponse> {
    if (!this.port) {
      return Promise.reject(new Error('KeePassXC port is not open'));
    }
    const existing = this.pending.get(action);
    if (existing) {
      this.pending.delete(action);
      existing.reject(new Error(`Superseded KeePassXC request "${action}"`));
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(action);
        reject(new Error(`KeePassXC request "${action}" timed out`));
      }, 10_000);

      this.pending.set(action, {
        resolve: (v) => {
          clearTimeout(timer);
          resolve(v);
        },
        reject: (e) => {
          clearTimeout(timer);
          reject(e);
        },
      });
      try {
        this.port!.postMessage(payload);
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(action);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  private async sendEncrypted(
    action: string,
    innerPayload: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    await this.ensureConnected();
    if (!this.serverPubKey) {
      throw new Error('KeePassXC handshake missing server public key');
    }

    const nonce = randomBytes(24);
    const plainBytes = utf8ToBytes(JSON.stringify(innerPayload));
    let sealed: Uint8Array<ArrayBuffer>;
    try {
      sealed = naclBoxSeal(plainBytes, nonce, this.serverPubKey, this.clientSecKey);
    } finally {
      wipeBytes(plainBytes);
    }

    const resp = await this.sendRaw(action, {
      action,
      message: bytesToBase64(sealed),
      nonce: bytesToBase64(nonce),
      clientID: this.clientId,
    });

    if (resp.error) {
      throw new Error(`KeePassXC error (${resp.errorCode ?? 'unknown'}): ${resp.error}`);
    }
    if (!resp.message || !resp.nonce) {
      return resp as unknown as Record<string, unknown>;
    }

    const opened = naclBoxOpen(
      base64ToBytes(resp.message),
      base64ToBytes(resp.nonce),
      this.serverPubKey,
      this.clientSecKey,
    );
    try {
      return JSON.parse(bytesToUtf8(opened)) as Record<string, unknown>;
    } catch {
      throw new Error('KeePassXC returned invalid JSON response');
    } finally {
      wipeBytes(opened);
    }
  }

  async testOrAssociate(): Promise<{ databaseHash: string; id: string }> {
    const pubB64 = bytesToBase64(this.clientPubKey);
    if (this.associatedId) {
      try {
        const tested = await this.sendEncrypted('test-associate', {
          action: 'test-associate',
          id: this.associatedId,
          key: pubB64,
        });
        if (tested.hash) {
          return { databaseHash: String(tested.hash), id: this.associatedId };
        }
      } catch {
        // Re-associate below
      }
    }

    const assoc = await this.sendEncrypted('associate', {
      action: 'associate',
      key: pubB64,
      idKey: pubB64,
    });
    this.associatedId = String(assoc.id ?? '');
    return {
      databaseHash: String(assoc.hash ?? ''),
      id: this.associatedId,
    };
  }

  async getTotpForUrl(url: string): Promise<Array<{ name: string; login: string; totp: string }>> {
    const assoc = await this.testOrAssociate();
    const logins = await this.sendEncrypted('get-logins', {
      action: 'get-logins',
      url,
      keys: [{ id: assoc.id, key: bytesToBase64(this.clientPubKey) }],
    });

    const entries = Array.isArray(logins.entries)
      ? (logins.entries as Array<{ name?: string; login?: string; uuid?: string }>)
      : [];

    const results: Array<{ name: string; login: string; totp: string }> = [];
    for (const entry of entries) {
      if (!entry.uuid) continue;
      const totpResp = await this.sendEncrypted('get-totp', {
        action: 'get-totp',
        uuid: entry.uuid,
      });
      if (typeof totpResp.totp === 'string' && totpResp.totp.length > 0) {
        results.push({
          name: entry.name ?? url,
          login: entry.login ?? '',
          totp: totpResp.totp,
        });
      }
    }
    return results;
  }

  disconnect(): void {
    for (const h of this.pending.values()) {
      h.reject(new Error('KeePassXC bridge disconnected'));
    }
    this.pending.clear();
    this.port?.disconnect();
    this.port = null;
    this.serverPubKey = null;
  }
}

export function getKeepassXcAllowedOriginsSnippet(extensionId: string): {
  hostFilename: string;
  paths: { macos: string; linux: string; windows: string };
  manifestJson: string;
} {
  const origin = `chrome-extension://${extensionId || '<YOUR_EXTENSION_ID>'}/`;
  return {
    hostFilename: `${BRAND.keepassxcNativeHost}.json`,
    paths: {
      macos: `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/${BRAND.keepassxcNativeHost}.json`,
      linux: `~/.config/google-chrome/NativeMessagingHosts/${BRAND.keepassxcNativeHost}.json`,
      windows: `HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\${BRAND.keepassxcNativeHost}`,
    },
    manifestJson: JSON.stringify(
      {
        name: BRAND.keepassxcNativeHost,
        description: 'KeePassXC integration with native messaging',
        path: '<KEEPASSXC_PROXY_BINARY_PATH>',
        type: 'stdio',
        allowed_origins: [origin],
      },
      null,
      2,
    ),
  };
}

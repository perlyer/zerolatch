import { describe, expect, it } from 'vitest';
import { bytesToHex, bytesToUtf8, hexToBytes, randomBytes, utf8ToBytes } from '../../src/core/crypto/bytes';
import {
  generateBoxKeyPair,
  getKeepassXcAllowedOriginsSnippet,
  naclBoxOpen,
  naclBoxSeal,
  x25519,
} from '../../src/core/sync/keepassxcBridge';

describe('KeePassXC Native Messaging NaCl crypto_box & X25519', () => {
  // RFC 7748 Section 6.1 Curve25519 Diffie-Hellman test vector
  it('matches RFC 7748 X25519 shared secret test vector', () => {
    const alicePriv = hexToBytes('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
    const bobPub = hexToBytes('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
    const expectedShared = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';

    const shared = x25519(alicePriv, bobPub);
    expect(bytesToHex(shared)).toBe(expectedShared);
  });

  it('encrypts and decrypts KeePassXC crypto_box messages symmetrically', () => {
    const client = generateBoxKeyPair();
    const server = generateBoxKeyPair();
    const nonce = randomBytes(24);
    const payload = JSON.stringify({ action: 'get-totp', uuid: 'entry-uuid-123' });

    const sealed = naclBoxSeal(utf8ToBytes(payload), nonce, server.publicKey, client.secretKey);
    const opened = naclBoxOpen(sealed, nonce, client.publicKey, server.secretKey);

    expect(bytesToUtf8(opened)).toBe(payload);
  });

  it('generates OS-specific Native Messaging allowed_origins guide', () => {
    const snippet = getKeepassXcAllowedOriginsSnippet('abcdefghijklmnop');
    expect(snippet.manifestJson).toContain('chrome-extension://abcdefghijklmnop/');
    expect(snippet.paths.macos).toContain('org.keepassxc.keepassxc_browser.json');
  });

  it('rejects invalid X25519 key lengths and invalid crypto_box nonce lengths', () => {
    const client = generateBoxKeyPair();
    const server = generateBoxKeyPair();
    expect(() => x25519(new Uint8Array(16), server.publicKey)).toThrow(/32 bytes/i);
    expect(() =>
      naclBoxSeal(utf8ToBytes('hi'), new Uint8Array(12), server.publicKey, client.secretKey),
    ).toThrow(/24 bytes/i);
    expect(() =>
      naclBoxOpen(utf8ToBytes('hi'), new Uint8Array(12), client.publicKey, server.secretKey),
    ).toThrow(/24 bytes/i);
  });
});

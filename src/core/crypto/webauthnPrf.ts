import { BRAND } from '../../config/brand';
import type { KeySlot } from '../types';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  hexToBytes,
  randomBytes,
  toArrayBuffer,
  utf8ToBytes,
} from './bytes';

interface PrfExtensionResults {
  prf?: {
    enabled?: boolean;
    results?: {
      first?: ArrayBuffer;
    };
  };
}

export function isWebAuthnPrfSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    typeof navigator.credentials?.create === 'function' &&
    typeof navigator.credentials?.get === 'function'
  );
}

export async function registerWebAuthnPrfCredential(
  userLabel = 'ZeroLatch User',
): Promise<{
  credentialIdBase64Url: string;
  prfSalt: Uint8Array<ArrayBuffer>;
  prfOutput: Uint8Array<ArrayBuffer>;
}> {
  if (!isWebAuthnPrfSupported()) {
    throw new Error('WebAuthn PRF is not supported in this context');
  }

  const challenge = randomBytes(32);
  const userId = randomBytes(16);
  const prfSalt = randomBytes(32);

  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge: toArrayBuffer(challenge),
      rp: {
        name: BRAND.name,
      },
      user: {
        id: toArrayBuffer(userId),
        name: userLabel,
        displayName: userLabel,
      },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 }, // ES256
        { type: 'public-key', alg: -257 }, // RS256
      ],
      authenticatorSelection: {
        userVerification: 'required',
        residentKey: 'preferred',
      },
      extensions: {
        prf: {
          eval: {
            first: toArrayBuffer(prfSalt),
          },
        },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!credential) {
    throw new Error('Passkey creation was cancelled');
  }

  const ext = credential.getClientExtensionResults() as PrfExtensionResults;
  const credentialIdBase64Url = bytesToBase64Url(new Uint8Array(credential.rawId));
  let first = ext.prf?.results?.first;

  // Some authenticators report prf.enabled=true on create() and only evaluate PRF on get()
  if (!first) {
    if (!ext.prf?.enabled) {
      throw new Error(
        'Selected authenticator does not support the WebAuthn PRF extension (required for zero-knowledge key wrapping)',
      );
    }
    const authResult = await evaluateWebAuthnPrf(credentialIdBase64Url, prfSalt);
    first = authResult.buffer;
  }

  return {
    credentialIdBase64Url,
    prfSalt,
    prfOutput: new Uint8Array(first),
  };
}

export async function evaluateWebAuthnPrf(
  credentialIdBase64Url: string,
  prfSalt: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!isWebAuthnPrfSupported()) {
    throw new Error('WebAuthn PRF is not supported in this context');
  }

  const challenge = randomBytes(32);
  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: toArrayBuffer(challenge),
      userVerification: 'required',
      allowCredentials: [
        {
          type: 'public-key',
          id: toArrayBuffer(base64UrlToBytes(credentialIdBase64Url)),
        },
      ],
      extensions: {
        prf: {
          eval: {
            first: toArrayBuffer(prfSalt),
          },
        },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error('Biometric verification cancelled');
  }

  const ext = assertion.getClientExtensionResults() as PrfExtensionResults;
  const first = ext.prf?.results?.first;
  if (!first) {
    throw new Error('Authenticator did not return PRF output');
  }
  return new Uint8Array(first);
}

export async function authenticateWithStoredPrfSlots(
  slots: KeySlot[],
): Promise<{
  credentialIdBase64Url: string;
  prfOutput: Uint8Array<ArrayBuffer>;
}> {
  const prfSlots = slots.filter(
    (s): s is Extract<KeySlot, { type: 'webauthn-prf' }> => s.type === 'webauthn-prf',
  );
  if (prfSlots.length === 0) {
    throw new Error('No biometric WebAuthn PRF key slots configured');
  }

  const challenge = randomBytes(32);
  const evalByCredential: Record<string, { first: ArrayBuffer }> = {};
  for (const slot of prfSlots) {
    evalByCredential[slot.credentialIdBase64Url] = {
      first: toArrayBuffer(hexToBytes(slot.prfSaltHex)),
    };
  }

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: toArrayBuffer(challenge),
      userVerification: 'required',
      allowCredentials: prfSlots.map((slot) => ({
        type: 'public-key' as const,
        id: toArrayBuffer(base64UrlToBytes(slot.credentialIdBase64Url)),
      })),
      extensions: {
        prf: {
          evalByCredential,
        },
      } as unknown as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error('Biometric verification cancelled');
  }

  const credentialIdBase64Url = bytesToBase64Url(new Uint8Array(assertion.rawId));
  const ext = assertion.getClientExtensionResults() as PrfExtensionResults;
  const first = ext.prf?.results?.first;
  if (!first) {
    throw new Error('Authenticator did not return PRF secret');
  }

  // Ensure deterministic 32-byte buffer
  const out = new Uint8Array(new ArrayBuffer(first.byteLength));
  out.set(new Uint8Array(first));
  void utf8ToBytes; // keep import clean if unused
  return { credentialIdBase64Url, prfOutput: out };
}

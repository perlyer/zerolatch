const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const BASE32_LOOKUP = new Map<string, number>(
  Array.from(BASE32_ALPHABET).map((ch, idx) => [ch, idx]),
);

/**
 * Normalizes a Base32 secret to RFC 4648 uppercase without whitespace, hyphens, or '=' padding.
 */
export function normalizeBase32(input: string): string {
  return input.replace(/[\s\-=]+/g, '').toUpperCase();
}

export function isValidBase32(input: string): boolean {
  const normalized = normalizeBase32(input);
  if (normalized.length === 0) return false;
  for (let i = 0; i < normalized.length; i++) {
    if (!BASE32_LOOKUP.has(normalized[i]!)) {
      return false;
    }
  }
  return true;
}

export function base32ToBytes(input: string): Uint8Array<ArrayBuffer> {
  const normalized = normalizeBase32(input);
  if (normalized.length === 0) {
    return new Uint8Array(new ArrayBuffer(0));
  }

  let bits = 0;
  let value = 0;
  const out = new Uint8Array(new ArrayBuffer(Math.floor((normalized.length * 5) / 8)));
  let offset = 0;

  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i]!;
    const idx = BASE32_LOOKUP.get(ch);
    if (idx === undefined) {
      throw new Error(`Invalid Base32 character: "${ch}"`);
    }
    value = (value << 5) | idx;
    bits += 5;

    if (bits >= 8) {
      out[offset++] = (value >>> (bits - 8)) & 0xff;
      bits -= 8;
    }
  }

  return offset === out.byteLength ? out : out.slice(0, offset);
}

export function bytesToBase32(bytes: Uint8Array, withPadding = false): string {
  if (bytes.length === 0) return '';

  let bits = 0;
  let value = 0;
  let output = '';

  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | (bytes[i] ?? 0);
    bits += 8;

    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]!;
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31]!;
  }

  if (withPadding) {
    const mod = output.length % 8;
    if (mod !== 0) {
      output += '='.repeat(8 - mod);
    }
  }

  return output;
}

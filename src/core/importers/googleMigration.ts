import { base32ToBytes, bytesToBase32 } from '../crypto/base32';
import { base64ToBytes, bytesToBase64, bytesToUtf8, utf8ToBytes, wipeBytes } from '../crypto/bytes';
import { parseIssuerAndAccount } from '../otp/labelParser';
import type { OtpAlgorithm, OtpEntryDraft, OtpKind } from '../types';

const MAX_MIGRATION_PAYLOAD_BYTES = 1024 * 1024; // 1 MiB
const MAX_MIGRATION_ENTRIES = 10_000;
const MAX_MIGRATION_BATCH_SIZE = 1_000;

export interface GoogleMigrationPacket {
  entries: OtpEntryDraft[];
  version: number;
  batchSize: number;
  batchIndex: number;
  batchId: number;
}

class BinaryReader {
  private pos = 0;
  constructor(private readonly data: Uint8Array) {}

  get eof(): boolean {
    return this.pos >= this.data.length;
  }

  readVarint(): number {
    let result = 0n;
    let shift = 0n;
    while (this.pos < this.data.length) {
      const byte = this.data[this.pos++]!;
      result |= BigInt(byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) {
        return Number(result);
      }
      shift += 7n;
      if (shift > 63n) {
        throw new Error('Protobuf varint overflow');
      }
    }
    throw new Error('Unexpected EOF reading protobuf varint');
  }

  readSignedVarint(): number {
    // Handle standard two's-complement 64-bit negative varint encoding used by int32/int64
    let result = 0n;
    let shift = 0n;
    while (this.pos < this.data.length) {
      const byte = this.data[this.pos++]!;
      result |= BigInt(byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) {
        if (result >= 1n << 63n) {
          result -= 1n << 64n;
        }
        return Number(result);
      }
      shift += 7n;
      if (shift > 70n) {
        throw new Error('Protobuf varint overflow');
      }
    }
    throw new Error('Unexpected EOF reading protobuf varint');
  }

  readBytes(): Uint8Array {
    const len = this.readVarint();
    if (len < 0 || this.pos + len > this.data.length) {
      throw new Error('Protobuf length-delimited field exceeds buffer');
    }
    const slice = this.data.subarray(this.pos, this.pos + len);
    this.pos += len;
    return slice;
  }

  skipField(wireType: number): void {
    switch (wireType) {
      case 0:
        this.readVarint();
        break;
      case 1:
        this.pos += 8;
        break;
      case 2: {
        const len = this.readVarint();
        this.pos += len;
        break;
      }
      case 5:
        this.pos += 4;
        break;
      default:
        throw new Error(`Unsupported protobuf wire type: ${wireType}`);
    }
    if (this.pos > this.data.length) {
      throw new Error('Protobuf skip exceeded buffer bounds');
    }
  }
}

function mapAlgorithm(enumVal: number): OtpAlgorithm {
  // Google Authenticator enum: 0=UNSPECIFIED, 1=SHA1, 2=SHA256, 3=SHA512, 4=MD5
  if (enumVal === 2) return 'SHA256';
  if (enumVal === 3) return 'SHA512';
  return 'SHA1';
}

function mapDigits(enumVal: number): 6 | 8 {
  // Google Authenticator enum: 0=UNSPECIFIED, 1=SIX, 2=EIGHT
  return enumVal === 2 ? 8 : 6;
}

function mapType(enumVal: number): OtpKind {
  // Google Authenticator enum: 0=UNSPECIFIED, 1=HOTP, 2=TOTP
  return enumVal === 1 ? 'hotp' : 'totp';
}

function decodeOtpParameters(bytes: Uint8Array): OtpEntryDraft | null {
  const reader = new BinaryReader(bytes);
  let secretBytes: Uint8Array = new Uint8Array(0);
  let name = '';
  let issuer = '';
  let algorithmEnum = 1;
  let digitsEnum = 1;
  let typeEnum = 2;
  let counter = 0;

  while (!reader.eof) {
    const tag = reader.readVarint();
    const fieldNumber = tag >>> 3;
    const wireType = tag & 0x07;

    switch (fieldNumber) {
      case 1: // bytes secret = 1
        if (wireType !== 2) throw new Error('Invalid wire type for OtpParameters.secret');
        secretBytes = reader.readBytes();
        break;
      case 2: // string name = 2
        if (wireType !== 2) throw new Error('Invalid wire type for OtpParameters.name');
        name = bytesToUtf8(reader.readBytes());
        break;
      case 3: // string issuer = 3
        if (wireType !== 2) throw new Error('Invalid wire type for OtpParameters.issuer');
        issuer = bytesToUtf8(reader.readBytes());
        break;
      case 4: // Algorithm algorithm = 4
        if (wireType !== 0) throw new Error('Invalid wire type for OtpParameters.algorithm');
        algorithmEnum = reader.readVarint();
        break;
      case 5: // DigitCount digits = 5
        if (wireType !== 0) throw new Error('Invalid wire type for OtpParameters.digits');
        digitsEnum = reader.readVarint();
        break;
      case 6: // OtpType type = 6
        if (wireType !== 0) throw new Error('Invalid wire type for OtpParameters.type');
        typeEnum = reader.readVarint();
        break;
      case 7: // int64 counter = 7
        if (wireType !== 0) throw new Error('Invalid wire type for OtpParameters.counter');
        counter = reader.readVarint();
        break;
      default:
        reader.skipField(wireType);
        break;
    }
  }

  if (secretBytes.length === 0) return null;

  const { issuer: resolvedIssuer, accountName: resolvedAccount } = parseIssuerAndAccount(
    issuer,
    name,
  );

  const kind = mapType(typeEnum);
  return {
    issuer: resolvedIssuer,
    accountName: resolvedAccount,
    secretBase32: bytesToBase32(secretBytes, false),
    kind,
    algorithm: mapAlgorithm(algorithmEnum),
    digits: mapDigits(digitsEnum),
    period: 30,
    ...(kind === 'hotp' ? { counter } : {}),
  };
}

export function decodeMigrationPayloadBytes(payloadBytes: Uint8Array): GoogleMigrationPacket {
  if (payloadBytes.byteLength > MAX_MIGRATION_PAYLOAD_BYTES) {
    throw new Error('Google migration payload exceeds maximum supported size');
  }
  const reader = new BinaryReader(payloadBytes);
  const entries: OtpEntryDraft[] = [];
  let version = 1;
  let batchSize = 1;
  let batchIndex = 0;
  let batchId = 0;

  while (!reader.eof) {
    const tag = reader.readVarint();
    const fieldNumber = tag >>> 3;
    const wireType = tag & 0x07;

    switch (fieldNumber) {
      case 1: {
        // repeated OtpParameters otp_parameters = 1
        if (wireType !== 2) throw new Error('Invalid wire type for otp_parameters');
        if (entries.length >= MAX_MIGRATION_ENTRIES) {
          throw new Error('Google migration payload exceeds maximum entry count');
        }
        const entry = decodeOtpParameters(reader.readBytes());
        if (entry) entries.push(entry);
        break;
      }
      case 2: // int32 version = 2
        if (wireType !== 0) throw new Error('Invalid wire type for version');
        version = reader.readSignedVarint();
        break;
      case 3: // int32 batch_size = 3
        if (wireType !== 0) throw new Error('Invalid wire type for batch_size');
        batchSize = Math.min(MAX_MIGRATION_BATCH_SIZE, Math.max(1, reader.readSignedVarint()));
        break;
      case 4: // int32 batch_index = 4
        if (wireType !== 0) throw new Error('Invalid wire type for batch_index');
        batchIndex = Math.max(0, reader.readSignedVarint());
        break;
      case 5: // int32 batch_id = 5
        if (wireType !== 0) throw new Error('Invalid wire type for batch_id');
        batchId = reader.readSignedVarint();
        break;
      default:
        reader.skipField(wireType);
        break;
    }
  }

  return { entries, version, batchSize, batchIndex, batchId };
}

export function parseGoogleMigrationUri(rawUri: string): GoogleMigrationPacket {
  const trimmed = rawUri.trim();
  if (!trimmed.toLowerCase().startsWith('otpauth-migration://')) {
    throw new Error('URI must start with otpauth-migration://');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Malformed otpauth-migration:// URI');
  }
  const rawData = parsed.searchParams.get('data');
  if (!rawData) {
    throw new Error('Google Authenticator migration URI is missing "data" parameter');
  }

  // Handle URL-encoded or raw URL-safe Base64 cleanly.
  // URLSearchParams decodes '+' in query strings as ' ', so restore ' ' -> '+' before stripping whitespace.
  let decodedParam: string;
  try {
    decodedParam = rawData.includes('%') ? decodeURIComponent(rawData) : rawData;
  } catch {
    throw new Error('Invalid percent-encoding in Google migration URI data parameter');
  }
  const standardB64 = decodedParam
    .replace(/ /g, '+')
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .replace(/[\r\n\t\s]+/g, '');
  const padLen = (4 - (standardB64.length % 4)) % 4;
  let payloadBytes: Uint8Array<ArrayBuffer>;
  try {
    payloadBytes = base64ToBytes(standardB64 + '='.repeat(padLen));
  } catch {
    throw new Error('Invalid Base64 in Google migration URI data parameter');
  }

  try {
    return decodeMigrationPayloadBytes(payloadBytes);
  } finally {
    wipeBytes(payloadBytes);
  }
}

/**
 * Reassembles multi-QR Google Authenticator exports sharing the same `batch_id`.
 */
export class GoogleMigrationBatchAssembler {
  private activeBatchId: number | null = null;
  private expectedBatchSize = 1;
  private readonly packetsByIndex = new Map<number, OtpEntryDraft[]>();

  addUri(rawUri: string): {
    packet: GoogleMigrationPacket;
    scannedCount: number;
    batchSize: number;
    isComplete: boolean;
    progressLabel: string;
  } {
    const packet = parseGoogleMigrationUri(rawUri);
    if (this.activeBatchId !== null && this.activeBatchId !== packet.batchId) {
      // Starting a new export series
      this.reset();
    }

    this.activeBatchId = packet.batchId;
    this.expectedBatchSize = Math.max(1, packet.batchSize);
    this.packetsByIndex.set(packet.batchIndex, packet.entries);

    const scannedCount = this.packetsByIndex.size;
    const isComplete = scannedCount >= this.expectedBatchSize;

    return {
      packet,
      scannedCount,
      batchSize: this.expectedBatchSize,
      isComplete,
      progressLabel: `Отсканировано ${scannedCount} из ${this.expectedBatchSize} QR-кодов`,
    };
  }

  getAllEntries(): OtpEntryDraft[] {
    const sortedIndices = Array.from(this.packetsByIndex.keys()).sort((a, b) => a - b);
    const out: OtpEntryDraft[] = [];
    for (const idx of sortedIndices) {
      const entries = this.packetsByIndex.get(idx);
      if (entries) out.push(...entries);
    }
    return out;
  }

  getStatus(): {
    batchId: number | null;
    scannedIndices: number[];
    batchSize: number;
    isComplete: boolean;
  } {
    const scannedIndices = Array.from(this.packetsByIndex.keys()).sort((a, b) => a - b);
    return {
      batchId: this.activeBatchId,
      scannedIndices,
      batchSize: this.expectedBatchSize,
      isComplete: this.activeBatchId !== null && scannedIndices.length >= this.expectedBatchSize,
    };
  }

  reset(): void {
    this.activeBatchId = null;
    this.expectedBatchSize = 1;
    this.packetsByIndex.clear();
  }
}

// --- Pure-TS Protobuf encoder for unit testing & local migration export ---

function writeVarint(out: number[], value: number): void {
  let v = BigInt(value);
  if (v < 0n) {
    v = (1n << 64n) + v;
  }
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
}

function writeLengthDelimited(out: number[], fieldNumber: number, bytes: Uint8Array): void {
  writeVarint(out, (fieldNumber << 3) | 2);
  writeVarint(out, bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    out.push(bytes[i]!);
  }
}

export function encodeGoogleMigrationUri(packet: GoogleMigrationPacket): string {
  const root: number[] = [];

  for (const entry of packet.entries) {
    const msg: number[] = [];
    const secretBytes = base32ToBytes(entry.secretBase32);
    writeLengthDelimited(msg, 1, secretBytes);
    writeLengthDelimited(msg, 2, utf8ToBytes(entry.accountName));
    if (entry.issuer) {
      writeLengthDelimited(msg, 3, utf8ToBytes(entry.issuer));
    }

    const algEnum = entry.algorithm === 'SHA256' ? 2 : entry.algorithm === 'SHA512' ? 3 : 1;
    writeVarint(msg, (4 << 3) | 0);
    writeVarint(msg, algEnum);

    const digitsEnum = entry.digits === 8 ? 2 : 1;
    writeVarint(msg, (5 << 3) | 0);
    writeVarint(msg, digitsEnum);

    const typeEnum = entry.kind === 'hotp' ? 1 : 2;
    writeVarint(msg, (6 << 3) | 0);
    writeVarint(msg, typeEnum);

    if (entry.kind === 'hotp' && entry.counter !== undefined) {
      writeVarint(msg, (7 << 3) | 0);
      writeVarint(msg, entry.counter);
    }

    writeLengthDelimited(root, 1, new Uint8Array(msg));
  }

  writeVarint(root, (2 << 3) | 0);
  writeVarint(root, packet.version);
  writeVarint(root, (3 << 3) | 0);
  writeVarint(root, packet.batchSize);
  writeVarint(root, (4 << 3) | 0);
  writeVarint(root, packet.batchIndex);
  writeVarint(root, (5 << 3) | 0);
  writeVarint(root, packet.batchId);

  const b64 = bytesToBase64(new Uint8Array(root));
  return `otpauth-migration://offline?data=${encodeURIComponent(b64)}`;
}

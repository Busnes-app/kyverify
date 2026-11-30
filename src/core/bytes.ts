/**
 * Pure byte encoding, decoding, hashing, and constant-time comparison helpers.
 * Uses Web Crypto API (available in Chrome MV3 service workers, Firefox MV3
 * background scripts, and Node 24+).
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export function utf8ToBytes(value: string): Uint8Array {
  return textEncoder.encode(value);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function concatBytes(...arrays: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) {
    total += a.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return out;
}

const LOWER_HEX_RE = /^[0-9a-f]+$/;

export function hexToBytes(hex: string, expectedBytes?: number): Uint8Array | null {
  if (hex.length === 0 || hex.length % 2 !== 0 || !LOWER_HEX_RE.test(hex)) {
    return null;
  }
  const byteLength = hex.length / 2;
  if (expectedBytes !== undefined && byteLength !== expectedBytes) {
    return null;
  }
  const out = new Uint8Array(byteLength);
  for (let i = 0; i < byteLength; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

const STANDARD_B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function base64ToBytes(encoded: string): Uint8Array | null {
  if (encoded.length === 0) {
    return new Uint8Array(0);
  }
  if (encoded.length % 4 !== 0 || !STANDARD_B64_RE.test(encoded)) {
    return null;
  }
  let binary: string;
  try {
    binary = atob(encoded);
  } catch {
    return null;
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  // Reject non-canonical trailing bits / padding.
  if (bytesToBase64(out) !== encoded) {
    return null;
  }
  return out;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

/**
 * Create a clean ArrayBuffer slice for SubtleCrypto (avoids SharedArrayBuffer
 * or oversized underlying ArrayBuffer issues).
 */
export function toBufferSource(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", toBufferSource(data));
  return new Uint8Array(digest);
}

export async function sha384(data: Uint8Array): Promise<Uint8Array> {
  const digest = await globalThis.crypto.subtle.digest("SHA-384", toBufferSource(data));
  return new Uint8Array(digest);
}

export async function sriSha384(data: Uint8Array): Promise<string> {
  const digest = await sha384(data);
  return `sha384-${bytesToBase64(digest)}`;
}

const SRI_SHA384_RE = /^sha384-[A-Za-z0-9+/]{64}$/;

export function isValidSriSha384(value: string): boolean {
  return SRI_SHA384_RE.test(value);
}

export function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

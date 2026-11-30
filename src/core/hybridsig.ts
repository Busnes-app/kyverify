/**
 * Ky hybridsig (ML-DSA-65 + Ed25519) wire-compatible with
 * github.com/Busnes-app/ky-primitives/hybridsig.
 *
 * Construction:
 *   D = SHA-256(label || 0x00 || msg)
 *   Both ML-DSA-65 (FIPS 204, empty context) and pure Ed25519 (RFC 8032)
 *   must verify over D.
 *
 * Encodings:
 *   public key: "mldsa65+ed25519\x00" (16) || ML-DSA-65 pk (1952) || Ed25519 pk (32) = 2000 bytes
 *   signature:  "mldsa65+ed25519\x00" (16) || ML-DSA-65 sig (3309) || Ed25519 sig (64) = 3389 bytes
 *   key ID:     "mldsa65+ed25519:" || hex(SHA-256("ky/hybridsig/1/key-id\x00" || encodedPublicKey))
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  bytesToHex,
  concatBytes,
  equalBytes,
  sha256,
  utf8ToBytes,
} from "./bytes.js";

export const HYBRIDSIG_ALG = "mldsa65+ed25519";
const TAG_BYTES = utf8ToBytes(`${HYBRIDSIG_ALG}\x00`);
const ID_LABEL_BYTES = utf8ToBytes("ky/hybridsig/1/key-id\x00");

export const MLDSA65_PUBLIC_KEY_BYTES = 1952;
export const MLDSA65_SIGNATURE_BYTES = 3309;
export const ED25519_PUBLIC_KEY_BYTES = 32;
export const ED25519_SIGNATURE_BYTES = 64;
export const HYBRIDSIG_SEED_BYTES = 32;

export const HYBRIDSIG_PUBLIC_KEY_BYTES =
  TAG_BYTES.length + MLDSA65_PUBLIC_KEY_BYTES + ED25519_PUBLIC_KEY_BYTES;
export const HYBRIDSIG_SIGNATURE_BYTES =
  TAG_BYTES.length + MLDSA65_SIGNATURE_BYTES + ED25519_SIGNATURE_BYTES;

export interface HybridPublicKey {
  readonly raw: Uint8Array;
  readonly mldsa65: Uint8Array;
  readonly ed25519: Uint8Array;
  readonly id: string;
}

export async function computeHybridKeyId(rawPublicKey: Uint8Array): Promise<string> {
  const digest = await sha256(concatBytes(ID_LABEL_BYTES, rawPublicKey));
  return `${HYBRIDSIG_ALG}:${bytesToHex(digest)}`;
}

export async function parseHybridPublicKey(bytes: Uint8Array): Promise<HybridPublicKey | null> {
  if (bytes.length !== HYBRIDSIG_PUBLIC_KEY_BYTES) {
    return null;
  }
  if (!equalBytes(bytes.subarray(0, TAG_BYTES.length), TAG_BYTES)) {
    return null;
  }
  const raw = new Uint8Array(bytes);
  const mldsaOffset = TAG_BYTES.length;
  const edOffset = mldsaOffset + MLDSA65_PUBLIC_KEY_BYTES;
  const mldsaKey = raw.subarray(mldsaOffset, edOffset);
  const edKey = raw.subarray(edOffset, HYBRIDSIG_PUBLIC_KEY_BYTES);
  const id = await computeHybridKeyId(raw);
  return {
    raw,
    mldsa65: mldsaKey,
    ed25519: edKey,
    id,
  };
}

async function computeDigest(label: string, msg: Uint8Array): Promise<Uint8Array | null> {
  if (label.length === 0 || label.includes("\x00")) {
    return null;
  }
  const labelBytes = utf8ToBytes(label);
  return sha256(concatBytes(labelBytes, new Uint8Array([0]), msg));
}

/**
 * Verify a ky-primitives hybridsig signature.
 * Always evaluates both ML-DSA-65 and Ed25519 halves; returns true only if both verify.
 */
export async function verifyHybridSignature(params: {
  readonly publicKey: HybridPublicKey;
  readonly label: string;
  readonly message: Uint8Array;
  readonly signature: Uint8Array;
}): Promise<boolean> {
  const { publicKey, label, message, signature } = params;

  if (signature.length !== HYBRIDSIG_SIGNATURE_BYTES) {
    return false;
  }
  if (!equalBytes(signature.subarray(0, TAG_BYTES.length), TAG_BYTES)) {
    return false;
  }

  const digest = await computeDigest(label, message);
  if (digest === null) {
    return false;
  }

  const mldsaSigOffset = TAG_BYTES.length;
  const edSigOffset = mldsaSigOffset + MLDSA65_SIGNATURE_BYTES;
  const mldsaSig = signature.subarray(mldsaSigOffset, edSigOffset);
  const edSig = signature.subarray(edSigOffset, HYBRIDSIG_SIGNATURE_BYTES);

  let mldsaOk: boolean;
  try {
    mldsaOk = ml_dsa65.verify(mldsaSig, digest, publicKey.mldsa65);
  } catch {
    mldsaOk = false;
  }

  let edOk: boolean;
  try {
    // zip215: false matches Go crypto/ed25519 strict verification (canonical encodings).
    edOk = ed25519.verify(edSig, digest, publicKey.ed25519, { zip215: false });
  } catch {
    edOk = false;
  }

  return mldsaOk && edOk;
}

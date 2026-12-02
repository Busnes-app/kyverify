/**
 * RFC 9180 HPKE Base Mode (mode = 0x00):
 *   KEM:  DHKEM(X25519, HKDF-SHA256) (0x0020)
 *   KDF:  HKDF-SHA256                (0x0001)
 *   AEAD: AES-256-GCM                (0x0002)
 *
 * Used to seal opt-in Krotri mismatch reports to the pinned report public key
 * (spec §3, "TLS, and a pin in KyVerify").
 *
 * Uses @noble/curves X25519 and Web Crypto HMAC-SHA256 + AES-256-GCM.
 */

import { x25519 } from "@noble/curves/ed25519.js";
import {
  base64ToBytes,
  bytesToBase64,
  concatBytes,
  randomBytes,
  toBufferSource,
  utf8ToBytes,
} from "./bytes.js";

const HPKE_VERSION = utf8ToBytes("HPKE-v1");
const KEM_ID = 0x0020;
const KDF_ID = 0x0001;
const AEAD_ID = 0x0002;
const MODE_BASE = 0x00;

const N_SECRET = 32;
const N_KEY = 32; // AES-256-GCM key length
const N_NONCE = 12; // AES-256-GCM nonce length
const N_ENC = 32; // X25519 public key length

export const REPORT_HPKE_SUITE = "DHKEM-X25519-HKDF-SHA256/HKDF-SHA256/AES-256-GCM";
export const REPORT_HPKE_INFO = utf8ToBytes("kyverify-report/1");

function i2osp(value: number, width: number): Uint8Array {
  const out = new Uint8Array(width);
  let v = value;
  for (let i = width - 1; i >= 0; i -= 1) {
    out[i] = v & 0xff;
    v >>>= 8;
  }
  return out;
}

const KEM_SUITE_ID = concatBytes(utf8ToBytes("KEM"), i2osp(KEM_ID, 2));
const HPKE_SUITE_ID = concatBytes(
  utf8ToBytes("HPKE"),
  i2osp(KEM_ID, 2),
  i2osp(KDF_ID, 2),
  i2osp(AEAD_ID, 2),
);

async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const keyBytes = key.length === 0 ? new Uint8Array(32) : key;
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    toBufferSource(keyBytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", cryptoKey, toBufferSource(data));
  return new Uint8Array(sig);
}

async function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Promise<Uint8Array> {
  return hmacSha256(salt, ikm);
}

async function hkdfExpand(prk: Uint8Array, info: Uint8Array, length: number): Promise<Uint8Array> {
  const out = new Uint8Array(length);
  let prev: Uint8Array = new Uint8Array(0);
  let offset = 0;
  let counter = 1;
  while (offset < length) {
    prev = await hmacSha256(prk, concatBytes(prev, info, new Uint8Array([counter])));
    const take = Math.min(prev.length, length - offset);
    out.set(prev.subarray(0, take), offset);
    offset += take;
    counter += 1;
  }
  return out;
}

async function labeledExtract(
  suiteId: Uint8Array,
  salt: Uint8Array,
  label: string,
  ikm: Uint8Array,
): Promise<Uint8Array> {
  const labeledIkm = concatBytes(HPKE_VERSION, suiteId, utf8ToBytes(label), ikm);
  return hkdfExtract(salt, labeledIkm);
}

async function labeledExpand(
  suiteId: Uint8Array,
  prk: Uint8Array,
  label: string,
  info: Uint8Array,
  length: number,
): Promise<Uint8Array> {
  const labeledInfo = concatBytes(
    i2osp(length, 2),
    HPKE_VERSION,
    suiteId,
    utf8ToBytes(label),
    info,
  );
  return hkdfExpand(prk, labeledInfo, length);
}

async function extractAndExpand(dh: Uint8Array, kemContext: Uint8Array): Promise<Uint8Array> {
  const eaePrk = await labeledExtract(KEM_SUITE_ID, new Uint8Array(0), "eae_prk", dh);
  return labeledExpand(KEM_SUITE_ID, eaePrk, "shared_secret", kemContext, N_SECRET);
}

export async function deriveX25519KeyPair(ikm: Uint8Array): Promise<{
  readonly privateKey: Uint8Array;
  readonly publicKey: Uint8Array;
}> {
  const dkpPrk = await labeledExtract(KEM_SUITE_ID, new Uint8Array(0), "dkp_prk", ikm);
  const sk = await labeledExpand(KEM_SUITE_ID, dkpPrk, "sk", new Uint8Array(0), 32);
  const pk = x25519.getPublicKey(sk);
  return { privateKey: sk, publicKey: pk };
}

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    acc |= bytes[i] ?? 0;
  }
  return acc === 0;
}

async function encap(
  pkR: Uint8Array,
  ephemeralPrivateKey?: Uint8Array,
): Promise<{ readonly sharedSecret: Uint8Array; readonly enc: Uint8Array }> {
  if (pkR.length !== N_ENC) {
    throw new Error("hpke: recipient public key must be 32 bytes");
  }
  const skE = ephemeralPrivateKey ?? randomBytes(32);
  const pkE = x25519.getPublicKey(skE);
  const dh = x25519.getSharedSecret(skE, pkR);
  if (isAllZero(dh)) {
    throw new Error("hpke: degenerate X25519 shared secret");
  }
  const kemContext = concatBytes(pkE, pkR);
  const sharedSecret = await extractAndExpand(dh, kemContext);
  return { sharedSecret, enc: pkE };
}

async function decap(enc: Uint8Array, skR: Uint8Array): Promise<Uint8Array> {
  if (enc.length !== N_ENC || skR.length !== 32) {
    throw new Error("hpke: invalid enc or secret key length");
  }
  const pkR = x25519.getPublicKey(skR);
  const dh = x25519.getSharedSecret(skR, enc);
  if (isAllZero(dh)) {
    throw new Error("hpke: degenerate X25519 shared secret");
  }
  const kemContext = concatBytes(enc, pkR);
  return extractAndExpand(dh, kemContext);
}

async function keyScheduleBase(
  sharedSecret: Uint8Array,
  info: Uint8Array,
): Promise<{ readonly key: Uint8Array; readonly baseNonce: Uint8Array }> {
  const empty = new Uint8Array(0);
  const pskIdHash = await labeledExtract(HPKE_SUITE_ID, empty, "psk_id_hash", empty);
  const infoHash = await labeledExtract(HPKE_SUITE_ID, empty, "info_hash", info);
  const ksContext = concatBytes(new Uint8Array([MODE_BASE]), pskIdHash, infoHash);

  const secret = await labeledExtract(HPKE_SUITE_ID, sharedSecret, "secret", empty);
  const key = await labeledExpand(HPKE_SUITE_ID, secret, "key", ksContext, N_KEY);
  const baseNonce = await labeledExpand(HPKE_SUITE_ID, secret, "base_nonce", ksContext, N_NONCE);
  return { key, baseNonce };
}

export async function hpkeSealBase(params: {
  readonly recipientPublicKey: Uint8Array;
  readonly plaintext: Uint8Array;
  readonly info: Uint8Array;
  readonly aad: Uint8Array;
  /** Optional deterministic ephemeral private key for RFC 9180 test vectors only. */
  readonly ephemeralPrivateKey?: Uint8Array;
}): Promise<{ readonly enc: Uint8Array; readonly ciphertext: Uint8Array }> {
  const { sharedSecret, enc } = await encap(
    params.recipientPublicKey,
    params.ephemeralPrivateKey,
  );
  const { key, baseNonce } = await keyScheduleBase(sharedSecret, params.info);
  const aesKey = await globalThis.crypto.subtle.importKey(
    "raw",
    toBufferSource(key),
    { name: "AES-GCM" },
    false,
    ["encrypt"],
  );
  const encrypted = await globalThis.crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toBufferSource(baseNonce),
      additionalData: toBufferSource(params.aad),
    },
    aesKey,
    toBufferSource(params.plaintext),
  );
  return { enc, ciphertext: new Uint8Array(encrypted) };
}

export async function hpkeOpenBase(params: {
  readonly recipientPrivateKey: Uint8Array;
  readonly enc: Uint8Array;
  readonly ciphertext: Uint8Array;
  readonly info: Uint8Array;
  readonly aad: Uint8Array;
}): Promise<Uint8Array> {
  const sharedSecret = await decap(params.enc, params.recipientPrivateKey);
  const { key, baseNonce } = await keyScheduleBase(sharedSecret, params.info);
  const aesKey = await globalThis.crypto.subtle.importKey(
    "raw",
    toBufferSource(key),
    { name: "AES-GCM" },
    false,
    ["decrypt"],
  );
  const decrypted = await globalThis.crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toBufferSource(baseNonce),
      additionalData: toBufferSource(params.aad),
    },
    aesKey,
    toBufferSource(params.ciphertext),
  );
  return new Uint8Array(decrypted);
}

export interface SealedReportEnvelope {
  readonly version: 1;
  readonly suite: typeof REPORT_HPKE_SUITE;
  readonly key_id: string;
  readonly enc: string;
  readonly ciphertext: string;
}

export async function sealZentriReport(params: {
  readonly keyId: string;
  readonly recipientPublicKeyBase64: string;
  readonly payloadJsonBytes: Uint8Array;
}): Promise<SealedReportEnvelope> {
  const pubKey = base64ToBytes(params.recipientPublicKeyBase64);
  if (pubKey === null || pubKey.length !== N_ENC) {
    throw new Error("hpke: invalid pinned report public key");
  }
  const aad = utf8ToBytes(`kyverify-report/1:${params.keyId}`);
  const { enc, ciphertext } = await hpkeSealBase({
    recipientPublicKey: pubKey,
    plaintext: params.payloadJsonBytes,
    info: REPORT_HPKE_INFO,
    aad,
  });
  return {
    version: 1,
    suite: REPORT_HPKE_SUITE,
    key_id: params.keyId,
    enc: bytesToBase64(enc),
    ciphertext: bytesToBase64(ciphertext),
  };
}

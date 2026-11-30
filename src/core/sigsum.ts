/**
 * Offline Sigsum transparency log proof verifier (Sigsum proof format v2).
 *
 * Verifies:
 * 1. Strict ASCII key=value parsing (version=2).
 * 2. Pinned log public key matches `log=` key hash.
 * 3. Submitter Ed25519 key hash matches an authorized release signer key, and
 *    `leaf=` signature verifies over `"sigsum.org/v1/tree-leaf\x00" || checksum`
 *    where `checksum = SHA-256(SHA-256(canonicalManifestBytes))`.
 * 4. Log Ed25519 signature verifies over the C2SP checkpoint:
 *      sigsum.org/v1/tree/<log_key_hash_hex>\n<size>\n<base64(root_hash)>\n
 * 5. At least `witnessThreshold` distinct pinned witnesses cosigned the exact
 *    checkpoint under `cosignature/v1\ntime <timestamp>\n<checkpoint>`.
 * 6. RFC 6962 Merkle inclusion proof from `leafHash` at `leaf_index` in tree of
 *    `size` recomputes `root_hash` byte-for-byte with no leftover nodes.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import {
  bytesToBase64,
  bytesToHex,
  concatBytes,
  equalBytes,
  hexToBytes,
  sha256,
  utf8ToBytes,
} from "./bytes.js";

const MAX_PROOF_BYTES = 16 * 1024;
const MAX_PROOF_LINES = 128;
const MAX_NODE_HASHES = 64;
const LEAF_PREFIX = utf8ToBytes("sigsum.org/v1/tree-leaf\x00");
const UINT_RE = /^(0|[1-9][0-9]*)$/;

export interface SigsumCosignature {
  readonly keyHashHex: string;
  readonly timestamp: bigint;
  readonly signature: Uint8Array;
}

export interface ParsedSigsumProof {
  readonly version: 2;
  readonly logKeyHashHex: string;
  readonly leafKeyHashHex: string;
  readonly leafKeyHash: Uint8Array;
  readonly leafSignature: Uint8Array;
  readonly treeSize: bigint;
  readonly rootHash: Uint8Array;
  readonly logSignature: Uint8Array;
  readonly cosignatures: readonly SigsumCosignature[];
  readonly leafIndex: bigint;
  readonly nodeHashes: readonly Uint8Array[];
}

export interface SigsumTrustPolicy {
  /** Map of lowercase 64-hex SHA-256(logPubKey) -> 32-byte Ed25519 log public key */
  readonly logPublicKeys: ReadonlyMap<string, Uint8Array>;
  /** Map of lowercase 64-hex SHA-256(witnessPubKey) -> 32-byte Ed25519 witness public key */
  readonly witnessPublicKeys: ReadonlyMap<string, Uint8Array>;
  /** Minimum distinct pinned witness cosignatures required (>= 1) */
  readonly witnessThreshold: number;
}

export type SigsumVerifyResult =
  | {
      readonly ok: true;
      readonly logKeyHashHex: string;
      readonly submitterKeyHashHex: string;
      readonly treeSize: bigint;
      readonly leafIndex: bigint;
      readonly validWitnessCount: number;
    }
  | {
      readonly ok: false;
      readonly reason: string;
    };

function parseBigUint(raw: string): bigint | null {
  if (!UINT_RE.test(raw) || raw.length > 20) {
    return null;
  }
  const value = BigInt(raw);
  if (value > 0xffff_ffff_ffff_ffffn) {
    return null;
  }
  return value;
}

export function parseSigsumProofV2(proofText: string): ParsedSigsumProof | null {
  if (proofText.length === 0 || proofText.length > MAX_PROOF_BYTES) {
    return null;
  }
  if (proofText.includes("\r") || proofText.includes("\x00")) {
    return null;
  }

  const lines = proofText.split("\n");
  if (lines.length > MAX_PROOF_LINES) {
    return null;
  }

  let versionSeen = false;
  let logKeyHashHex: string | null = null;
  let leafKeyHashHex: string | null = null;
  let leafKeyHash: Uint8Array | null = null;
  let leafSignature: Uint8Array | null = null;
  let treeSize: bigint | null = null;
  let rootHash: Uint8Array | null = null;
  let logSignature: Uint8Array | null = null;
  const cosignatures: SigsumCosignature[] = [];
  let leafIndex: bigint | null = null;
  const nodeHashes: Uint8Array[] = [];

  for (const line of lines) {
    if (line === "") {
      continue;
    }
    const eqIdx = line.indexOf("=");
    if (eqIdx <= 0) {
      return null;
    }
    const key = line.slice(0, eqIdx);
    const val = line.slice(eqIdx + 1);

    switch (key) {
      case "version": {
        if (versionSeen || val !== "2") {
          return null;
        }
        versionSeen = true;
        break;
      }
      case "log": {
        if (logKeyHashHex !== null) {
          return null;
        }
        const parsed = hexToBytes(val, 32);
        if (parsed === null) {
          return null;
        }
        logKeyHashHex = val;
        break;
      }
      case "leaf": {
        if (leafKeyHash !== null) {
          return null;
        }
        const parts = val.split(" ");
        if (parts.length !== 2) {
          return null;
        }
        const khHex = parts[0] ?? "";
        const sigHex = parts[1] ?? "";
        const kh = hexToBytes(khHex, 32);
        const sig = hexToBytes(sigHex, 64);
        if (kh === null || sig === null) {
          return null;
        }
        leafKeyHashHex = khHex;
        leafKeyHash = kh;
        leafSignature = sig;
        break;
      }
      case "size": {
        if (treeSize !== null) {
          return null;
        }
        const parsed = parseBigUint(val);
        if (parsed === null || parsed < 1n) {
          return null;
        }
        treeSize = parsed;
        break;
      }
      case "root_hash": {
        if (rootHash !== null) {
          return null;
        }
        const parsed = hexToBytes(val, 32);
        if (parsed === null) {
          return null;
        }
        rootHash = parsed;
        break;
      }
      case "signature": {
        if (logSignature !== null) {
          return null;
        }
        const parsed = hexToBytes(val, 64);
        if (parsed === null) {
          return null;
        }
        logSignature = parsed;
        break;
      }
      case "cosignature": {
        const parts = val.split(" ");
        if (parts.length !== 3) {
          return null;
        }
        const witnessKhHex = parts[0] ?? "";
        const tsRaw = parts[1] ?? "";
        const sigHex = parts[2] ?? "";
        if (hexToBytes(witnessKhHex, 32) === null) {
          return null;
        }
        const timestamp = parseBigUint(tsRaw);
        const signature = hexToBytes(sigHex, 64);
        if (timestamp === null || signature === null) {
          return null;
        }
        cosignatures.push({ keyHashHex: witnessKhHex, timestamp, signature });
        break;
      }
      case "leaf_index": {
        if (leafIndex !== null) {
          return null;
        }
        const parsed = parseBigUint(val);
        if (parsed === null) {
          return null;
        }
        leafIndex = parsed;
        break;
      }
      case "node_hash": {
        if (nodeHashes.length >= MAX_NODE_HASHES) {
          return null;
        }
        const parsed = hexToBytes(val, 32);
        if (parsed === null) {
          return null;
        }
        nodeHashes.push(parsed);
        break;
      }
      default:
        // Reject unknown keys strictly.
        return null;
    }
  }

  if (
    !versionSeen ||
    logKeyHashHex === null ||
    leafKeyHashHex === null ||
    leafKeyHash === null ||
    leafSignature === null ||
    treeSize === null ||
    rootHash === null ||
    logSignature === null
  ) {
    return null;
  }

  if (treeSize === 1n) {
    if (leafIndex !== null && leafIndex !== 0n) {
      return null;
    }
    if (nodeHashes.length !== 0) {
      return null;
    }
    leafIndex = 0n;
  } else {
    if (leafIndex === null || leafIndex >= treeSize || nodeHashes.length === 0) {
      return null;
    }
  }

  return {
    version: 2,
    logKeyHashHex,
    leafKeyHashHex,
    leafKeyHash,
    leafSignature,
    treeSize,
    rootHash,
    logSignature,
    cosignatures,
    leafIndex,
    nodeHashes,
  };
}

export function formatSigsumCheckpoint(
  logKeyHashHex: string,
  treeSize: bigint,
  rootHash: Uint8Array,
): Uint8Array {
  const origin = `sigsum.org/v1/tree/${logKeyHashHex}`;
  const text = `${origin}\n${treeSize.toString(10)}\n${bytesToBase64(rootHash)}\n`;
  return utf8ToBytes(text);
}

export function formatSigsumCosignatureMessage(
  timestamp: bigint,
  checkpointBytes: Uint8Array,
): Uint8Array {
  const header = utf8ToBytes(`cosignature/v1\ntime ${timestamp.toString(10)}\n`);
  return concatBytes(header, checkpointBytes);
}

export async function computeSigsumLeafHash(
  checksum: Uint8Array,
  leafSignature: Uint8Array,
  submitterKeyHash: Uint8Array,
): Promise<Uint8Array> {
  return sha256(concatBytes(new Uint8Array([0x00]), checksum, leafSignature, submitterKeyHash));
}

export async function computeSigsumNodeHash(
  left: Uint8Array,
  right: Uint8Array,
): Promise<Uint8Array> {
  return sha256(concatBytes(new Uint8Array([0x01]), left, right));
}

/**
 * RFC 6962 / Sigsum Merkle inclusion proof verification.
 * Returns true iff the path from `leafHash` at `leafIndex` in tree of `treeSize`
 * consumes every element of `nodeHashes` and matches `expectedRootHash`.
 */
export async function verifyMerkleInclusion(params: {
  readonly leafHash: Uint8Array;
  readonly leafIndex: bigint;
  readonly treeSize: bigint;
  readonly nodeHashes: readonly Uint8Array[];
  readonly expectedRootHash: Uint8Array;
}): Promise<boolean> {
  const { leafHash, leafIndex, treeSize, nodeHashes, expectedRootHash } = params;

  if (treeSize < 1n || leafIndex < 0n || leafIndex >= treeSize) {
    return false;
  }

  let fn = leafIndex;
  let sn = treeSize - 1n;
  let r = leafHash;

  for (const p of nodeHashes) {
    if (sn === 0n) {
      // Extra unused node hashes in proof.
      return false;
    }
    if ((fn & 1n) === 1n || fn === sn) {
      r = await computeSigsumNodeHash(p, r);
      while ((fn & 1n) === 0n && fn !== 0n) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else {
      r = await computeSigsumNodeHash(r, p);
    }
    fn >>= 1n;
    sn >>= 1n;
  }

  if (sn !== 0n) {
    return false;
  }
  return equalBytes(r, expectedRootHash);
}

/**
 * Verify a Sigsum v2 proof over `messageBytes` (the canonical manifest JSON bytes).
 * In Sigsum, the logged leaf checksum is SHA-256(SHA-256(messageBytes)).
 */
export async function verifySigsumProof(params: {
  readonly proofText: string;
  readonly messageBytes: Uint8Array;
  readonly authorizedSubmitterEd25519Keys: ReadonlyMap<string, Uint8Array>;
  readonly trustPolicy: SigsumTrustPolicy;
}): Promise<SigsumVerifyResult> {
  const { proofText, messageBytes, authorizedSubmitterEd25519Keys, trustPolicy } = params;

  if (trustPolicy.witnessThreshold < 1) {
    return { ok: false, reason: "invalid-witness-threshold" };
  }

  const proof = parseSigsumProofV2(proofText);
  if (proof === null) {
    return { ok: false, reason: "malformed-sigsum-proof" };
  }

  const logPubKey = trustPolicy.logPublicKeys.get(proof.logKeyHashHex);
  if (logPubKey === undefined) {
    return { ok: false, reason: "untrusted-sigsum-log" };
  }
  // Sanity-check key hash matches pinned key.
  const actualLogKeyHashHex = bytesToHex(await sha256(logPubKey));
  if (actualLogKeyHashHex !== proof.logKeyHashHex) {
    return { ok: false, reason: "log-key-hash-mismatch" };
  }

  const submitterPubKey = authorizedSubmitterEd25519Keys.get(proof.leafKeyHashHex);
  if (submitterPubKey === undefined) {
    return { ok: false, reason: "untrusted-sigsum-submitter" };
  }
  const actualSubmitterKhHex = bytesToHex(await sha256(submitterPubKey));
  if (actualSubmitterKhHex !== proof.leafKeyHashHex) {
    return { ok: false, reason: "submitter-key-hash-mismatch" };
  }

  // Sigsum leaf checksum = SHA-256(SHA-256(messageBytes)).
  const messageHash = await sha256(messageBytes);
  const checksum = await sha256(messageHash);

  // Verify submitter leaf signature over "sigsum.org/v1/tree-leaf\x00" || checksum.
  const leafSignInput = concatBytes(LEAF_PREFIX, checksum);
  let leafSigOk: boolean;
  try {
    leafSigOk = ed25519.verify(proof.leafSignature, leafSignInput, submitterPubKey, {
      zip215: false,
    });
  } catch {
    leafSigOk = false;
  }
  if (!leafSigOk) {
    return { ok: false, reason: "invalid-sigsum-leaf-signature" };
  }

  // Verify log checkpoint signature.
  const checkpointBytes = formatSigsumCheckpoint(
    proof.logKeyHashHex,
    proof.treeSize,
    proof.rootHash,
  );
  let logSigOk: boolean;
  try {
    logSigOk = ed25519.verify(proof.logSignature, checkpointBytes, logPubKey, {
      zip215: false,
    });
  } catch {
    logSigOk = false;
  }
  if (!logSigOk) {
    return { ok: false, reason: "invalid-sigsum-log-signature" };
  }

  // Verify distinct pinned witness cosignatures.
  const validWitnesses = new Set<string>();
  for (const cosig of proof.cosignatures) {
    if (validWitnesses.has(cosig.keyHashHex)) {
      continue;
    }
    const witnessPubKey = trustPolicy.witnessPublicKeys.get(cosig.keyHashHex);
    if (witnessPubKey === undefined) {
      continue;
    }
    const actualWitnessKh = bytesToHex(await sha256(witnessPubKey));
    if (actualWitnessKh !== cosig.keyHashHex) {
      continue;
    }
    const cosigMsg = formatSigsumCosignatureMessage(cosig.timestamp, checkpointBytes);
    let ok: boolean;
    try {
      ok = ed25519.verify(cosig.signature, cosigMsg, witnessPubKey, { zip215: false });
    } catch {
      ok = false;
    }
    if (ok) {
      validWitnesses.add(cosig.keyHashHex);
    }
  }

  if (validWitnesses.size < trustPolicy.witnessThreshold) {
    return { ok: false, reason: "insufficient-sigsum-witness-cosignatures" };
  }

  // Verify Merkle inclusion proof.
  const leafHash = await computeSigsumLeafHash(checksum, proof.leafSignature, proof.leafKeyHash);
  const included = await verifyMerkleInclusion({
    leafHash,
    leafIndex: proof.leafIndex,
    treeSize: proof.treeSize,
    nodeHashes: proof.nodeHashes,
    expectedRootHash: proof.rootHash,
  });
  if (!included) {
    return { ok: false, reason: "invalid-sigsum-inclusion-proof" };
  }

  return {
    ok: true,
    logKeyHashHex: proof.logKeyHashHex,
    submitterKeyHashHex: proof.leafKeyHashHex,
    treeSize: proof.treeSize,
    leafIndex: proof.leafIndex,
    validWitnessCount: validWitnesses.size,
  };
}

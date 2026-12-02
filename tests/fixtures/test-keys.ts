/**
 * TEST-ONLY cryptographic fixtures and helpers.
 *
 * NEVER use any key or seed from this file for production releases, Sigsum logs,
 * or reports.krotri.app. Production keys are held offline by the owner.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import type { KyAppId, ReleaseChannel } from "../../src/config/origins.js";
import {
  bytesToBase64,
  bytesToHex,
  concatBytes,
  sha256,
  sriSha384,
  utf8ToBytes,
} from "../../src/core/bytes.js";
import {
  computeHybridKeyId,
  HYBRIDSIG_ALG,
  parseHybridPublicKey,
  type HybridPublicKey,
} from "../../src/core/hybridsig.js";
import { canonicalizeJsonBytes } from "../../src/core/jcs.js";
import {
  RELEASE_MANIFEST_TYPE,
  RELEASE_SIGNATURE_DOMAIN,
  type ReleaseManifest,
  type SignedReleaseEnvelope,
  type TrustAnchors,
} from "../../src/core/manifest.js";
import {
  computeSigsumLeafHash,
  computeSigsumNodeHash,
  formatSigsumCheckpoint,
  formatSigsumCosignatureMessage,
  type SigsumTrustPolicy,
} from "../../src/core/sigsum.js";

const TAG_BYTES = utf8ToBytes(`${HYBRIDSIG_ALG}\x00`);
const LEAF_PREFIX = utf8ToBytes("sigsum.org/v1/tree-leaf\x00");

export interface TestHybridKeyPair {
  readonly mldsaSecretKey: Uint8Array;
  readonly ed25519SecretKey: Uint8Array;
  readonly publicKey: HybridPublicKey;
  readonly publicKeyBase64: string;
}

export async function makeTestHybridKeyPair(seedByte: number): Promise<TestHybridKeyPair> {
  const mldsaSeed = new Uint8Array(32).fill(seedByte);
  const edSeed = new Uint8Array(32).fill((seedByte + 0x55) & 0xff);
  const mldsaKp = ml_dsa65.keygen(mldsaSeed);
  const edPub = ed25519.getPublicKey(edSeed);
  const encodedPub = concatBytes(TAG_BYTES, mldsaKp.publicKey, edPub);
  const parsed = await parseHybridPublicKey(encodedPub);
  if (parsed === null) {
    throw new Error("failed to build test hybrid public key");
  }
  const id = await computeHybridKeyId(encodedPub);
  if (id !== parsed.id) {
    throw new Error("unexpected hybrid key id mismatch");
  }
  return {
    mldsaSecretKey: mldsaKp.secretKey,
    ed25519SecretKey: edSeed,
    publicKey: parsed,
    publicKeyBase64: bytesToBase64(encodedPub),
  };
}

export async function signTestHybrid(
  kp: TestHybridKeyPair,
  label: string,
  message: Uint8Array,
): Promise<Uint8Array> {
  const digest = await sha256(concatBytes(utf8ToBytes(label), new Uint8Array([0]), message));
  const mldsaSig = ml_dsa65.sign(digest, kp.mldsaSecretKey);
  const edSig = ed25519.sign(digest, kp.ed25519SecretKey);
  return concatBytes(TAG_BYTES, mldsaSig, edSig);
}

export interface TestEdKeyPair {
  readonly secretKey: Uint8Array;
  readonly publicKey: Uint8Array;
  readonly keyHash: Uint8Array;
  readonly keyHashHex: string;
}

export async function makeTestEdKeyPair(seedByte: number): Promise<TestEdKeyPair> {
  const sk = new Uint8Array(32).fill(seedByte);
  const pk = ed25519.getPublicKey(sk);
  const kh = await sha256(pk);
  return {
    secretKey: sk,
    publicKey: pk,
    keyHash: kh,
    keyHashHex: bytesToHex(kh),
  };
}

/**
 * Compute RFC 6962 Merkle root hash and inclusion proof for leafIndex in leaves.
 */
async function computeTreeRoot(leaves: readonly Uint8Array[]): Promise<Uint8Array> {
  if (leaves.length === 1) {
    return leaves[0]!;
  }
  // Largest power of two strictly less than leaves.length.
  let split = 1;
  while ((split << 1) < leaves.length) {
    split <<= 1;
  }
  const left = await computeTreeRoot(leaves.slice(0, split));
  const right = await computeTreeRoot(leaves.slice(split));
  return computeSigsumNodeHash(left, right);
}

async function computeInclusionPath(
  leaves: readonly Uint8Array[],
  index: number,
): Promise<Uint8Array[]> {
  if (leaves.length <= 1) {
    return [];
  }
  let split = 1;
  while ((split << 1) < leaves.length) {
    split <<= 1;
  }
  if (index < split) {
    const sub = await computeInclusionPath(leaves.slice(0, split), index);
    const sibling = await computeTreeRoot(leaves.slice(split));
    return [...sub, sibling];
  }
  const sub = await computeInclusionPath(leaves.slice(split), index - split);
  const sibling = await computeTreeRoot(leaves.slice(0, split));
  return [...sub, sibling];
}

export async function buildTestSigsumProof(params: {
  readonly messageBytes: Uint8Array;
  readonly submitterSecretKey: Uint8Array;
  readonly logKey: TestEdKeyPair;
  readonly witnesses: readonly TestEdKeyPair[];
  readonly treeSize?: number;
  readonly leafIndex?: number;
  readonly timestamp?: bigint;
}): Promise<string> {
  const treeSize = params.treeSize ?? 5;
  const leafIndex = params.leafIndex ?? 2;
  const timestamp = params.timestamp ?? 1795910400n;

  const submitterPub = ed25519.getPublicKey(params.submitterSecretKey);
  const submitterKeyHash = await sha256(submitterPub);
  const checksum = await sha256(await sha256(params.messageBytes));
  const leafSig = ed25519.sign(concatBytes(LEAF_PREFIX, checksum), params.submitterSecretKey);
  const targetLeafHash = await computeSigsumLeafHash(checksum, leafSig, submitterKeyHash);

  const leaves: Uint8Array[] = [];
  for (let i = 0; i < treeSize; i += 1) {
    if (i === leafIndex) {
      leaves.push(targetLeafHash);
    } else {
      leaves.push(await sha256(utf8ToBytes(`dummy-leaf-${i}`)));
    }
  }

  const rootHash = await computeTreeRoot(leaves);
  const nodeHashes = await computeInclusionPath(leaves, leafIndex);

  const checkpoint = formatSigsumCheckpoint(
    params.logKey.keyHashHex,
    BigInt(treeSize),
    rootHash,
  );
  const logSig = ed25519.sign(checkpoint, params.logKey.secretKey);

  const lines: string[] = [
    "version=2",
    `log=${params.logKey.keyHashHex}`,
    `leaf=${bytesToHex(submitterKeyHash)} ${bytesToHex(leafSig)}`,
    "",
    `size=${treeSize}`,
    `root_hash=${bytesToHex(rootHash)}`,
    `signature=${bytesToHex(logSig)}`,
  ];

  for (const w of params.witnesses) {
    const cosigMsg = formatSigsumCosignatureMessage(timestamp, checkpoint);
    const wSig = ed25519.sign(cosigMsg, w.secretKey);
    lines.push(`cosignature=${w.keyHashHex} ${timestamp.toString(10)} ${bytesToHex(wSig)}`);
  }

  if (treeSize > 1) {
    lines.push("");
    lines.push(`leaf_index=${leafIndex}`);
    for (const nh of nodeHashes) {
      lines.push(`node_hash=${bytesToHex(nh)}`);
    }
  }

  return `${lines.join("\n")}\n`;
}

export async function makeTestTrustFixture(): Promise<{
  readonly releaseKey1: TestHybridKeyPair;
  readonly releaseKey2: TestHybridKeyPair;
  readonly releaseKey3: TestHybridKeyPair;
  readonly logKey: TestEdKeyPair;
  readonly witness1: TestEdKeyPair;
  readonly witness2: TestEdKeyPair;
  readonly sigsumPolicy: SigsumTrustPolicy;
  readonly trustAnchors1of1: TrustAnchors;
  readonly trustAnchors2of3: TrustAnchors;
}> {
  const [releaseKey1, releaseKey2, releaseKey3, logKey, witness1, witness2] = await Promise.all([
    makeTestHybridKeyPair(0x11),
    makeTestHybridKeyPair(0x22),
    makeTestHybridKeyPair(0x33),
    makeTestEdKeyPair(0xa1),
    makeTestEdKeyPair(0xb1),
    makeTestEdKeyPair(0xb2),
  ]);

  const sigsumPolicy: SigsumTrustPolicy = {
    logPublicKeys: new Map([[logKey.keyHashHex, logKey.publicKey]]),
    witnessPublicKeys: new Map([
      [witness1.keyHashHex, witness1.publicKey],
      [witness2.keyHashHex, witness2.publicKey],
    ]),
    witnessThreshold: 2,
  };

  const trustAnchors1of1: TrustAnchors = {
    releasePublicKeysBase64: [releaseKey1.publicKeyBase64],
    releaseSignatureThreshold: 1,
    isOfficialKyTrustAnchor: true,
    sigsum: sigsumPolicy,
    builtinFloors: {
      "kydrive-web:stable": 10,
      "kypost-web:stable": 1,
    },
  };

  const trustAnchors2of3: TrustAnchors = {
    releasePublicKeysBase64: [
      releaseKey1.publicKeyBase64,
      releaseKey2.publicKeyBase64,
      releaseKey3.publicKeyBase64,
    ],
    releaseSignatureThreshold: 2,
    isOfficialKyTrustAnchor: true,
    sigsum: sigsumPolicy,
    builtinFloors: {
      "kydrive-web:stable": 10,
    },
  };

  return {
    releaseKey1,
    releaseKey2,
    releaseKey3,
    logKey,
    witness1,
    witness2,
    sigsumPolicy,
    trustAnchors1of1,
    trustAnchors2of3,
  };
}

export async function makeTestManifest(overrides?: {
  readonly app?: KyAppId;
  readonly channel?: ReleaseChannel;
  readonly version?: string;
  readonly sequence?: number;
  readonly min_sequence?: number;
  readonly scriptBytes?: Uint8Array;
  readonly htmlBytes?: Uint8Array;
  readonly cssBytes?: Uint8Array;
}): Promise<ReleaseManifest> {
  const scriptBytes = overrides?.scriptBytes ?? utf8ToBytes('console.info("ok");\n');
  const htmlBytes = overrides?.htmlBytes ?? utf8ToBytes("<!doctype html><html><body>ok</body></html>");
  const cssBytes = overrides?.cssBytes ?? utf8ToBytes("body{margin:0}\n");

  const [scriptHash, htmlHash, cssHash] = await Promise.all([
    sriSha384(scriptBytes),
    sriSha384(htmlBytes),
    sriSha384(cssBytes),
  ]);

  return {
    type: RELEASE_MANIFEST_TYPE,
    app: overrides?.app ?? "kydrive-web",
    version: overrides?.version ?? "2026.12.1",
    channel: overrides?.channel ?? "stable",
    sequence: overrides?.sequence ?? 42,
    min_sequence: overrides?.min_sequence ?? 39,
    source: {
      repo: "Busnes-app/kydrive-server",
      commit: "0123456789abcdef0123456789abcdef01234567",
    },
    documents: {
      "/index.html": htmlHash,
    },
    files: {
      "/assets/index-3f9a.js": scriptHash,
      "/assets/index-77d0.css": cssHash,
    },
    csp: `default-src 'none'; script-src '${scriptHash}'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'; form-action 'self'`,
    created: "2026-12-01T10:00:00Z",
  };
}

export async function signTestReleaseEnvelope(params: {
  readonly manifest: ReleaseManifest;
  readonly signers: readonly TestHybridKeyPair[];
  readonly logKey: TestEdKeyPair;
  readonly witnesses: readonly TestEdKeyPair[];
  readonly submitter?: TestHybridKeyPair;
}): Promise<SignedReleaseEnvelope> {
  const canonical = canonicalizeJsonBytes(params.manifest);
  const signatures = [];
  for (const kp of params.signers) {
    const sig = await signTestHybrid(kp, RELEASE_SIGNATURE_DOMAIN, canonical);
    signatures.push({
      key_id: kp.publicKey.id,
      sig: bytesToBase64(sig),
    });
  }
  const submitter = params.submitter ?? params.signers[0]!;
  const logProof = await buildTestSigsumProof({
    messageBytes: canonical,
    submitterSecretKey: submitter.ed25519SecretKey,
    logKey: params.logKey,
    witnesses: params.witnesses,
  });
  return {
    manifest: params.manifest,
    signatures,
    log_proof: logProof,
  };
}

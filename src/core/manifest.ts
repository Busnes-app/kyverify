/**
 * Release manifest schema, key rotation chain verification, and full release
 * envelope verification (spec §1).
 *
 * Every untrusted manifest envelope MUST pass:
 * 1. Strict schema validation (kyverify-release/1, exact paths, SHA-384 SRI hashes).
 * 2. Strict CSP base-policy validation (src/core/csp.ts).
 * 3. Optional chained key rotation verification (signed by old key threshold +
 *    proof of possession by every new key + Sigsum inclusion).
 * 4. Threshold hybridsig verification under domain "kyverify-release-v1"
 *    (distinct trusted keys >= threshold; both ML-DSA-65 and Ed25519 halves).
 * 5. Offline Sigsum v2 transparency proof verification bound to
 *    SHA-256(SHA-256(JCS(manifest))), authorized submitter key, pinned log key,
 *    and >= witnessThreshold distinct pinned witnesses.
 * 6. App + channel binding to the enrolled origin.
 * 7. Monotonic rollback floor check: sequence >= max(builtinFloor, storedFloor).
 */

import { isKyAppId, isReleaseChannel, type KyAppId, type ReleaseChannel } from "../config/origins.js";
import { base64ToBytes, bytesToHex, hasControlChars, isValidSriSha384, sha256 } from "./bytes.js";
import { validateManifestCsp } from "./csp.js";
import {
  parseHybridPublicKey,
  verifyHybridSignature,
  type HybridPublicKey,
} from "./hybridsig.js";
import { canonicalizeJsonBytes } from "./jcs.js";
import { verifySigsumProof, type SigsumTrustPolicy } from "./sigsum.js";

export const RELEASE_MANIFEST_TYPE = "kyverify-release/1";
export const RELEASE_SIGNATURE_DOMAIN = "kyverify-release-v1";
export const ROTATION_STATEMENT_TYPE = "kyverify-key-rotation/1";
export const ROTATION_SIGNATURE_DOMAIN = "kyverify-key-rotation-v1";

const COMMIT_HEX_RE = /^[0-9a-f]{40}$/;
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const VERSION_RE = /^[A-Za-z0-9._+-]{1,64}$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const MAX_FILES_PER_MANIFEST = 512;
const MAX_DOCUMENTS_PER_MANIFEST = 64;
const MAX_ROTATION_CHAIN_LENGTH = 8;

export interface ReleaseManifest {
  readonly type: typeof RELEASE_MANIFEST_TYPE;
  readonly app: KyAppId;
  readonly version: string;
  readonly channel: ReleaseChannel;
  readonly sequence: number;
  readonly min_sequence: number;
  readonly source: {
    readonly repo: string;
    readonly commit: string;
  };
  readonly documents: Readonly<Record<string, string>>;
  readonly files: Readonly<Record<string, string>>;
  readonly csp: string;
  readonly created: string;
}

export interface EnvelopeSignature {
  readonly key_id: string;
  readonly sig: string; // standard base64 encoded hybridsig (3389 bytes)
}

export interface KeyRotationStatement {
  readonly type: typeof ROTATION_STATEMENT_TYPE;
  readonly serial: number;
  readonly new_keys: readonly string[]; // standard base64 encoded hybridsig public keys
  readonly new_threshold: number;
  readonly created: string;
}

export interface SignedKeyRotation {
  readonly statement: KeyRotationStatement;
  readonly old_signatures: readonly EnvelopeSignature[];
  readonly new_signatures: readonly EnvelopeSignature[];
  readonly log_proof: string;
}

export interface SignedReleaseEnvelope {
  readonly manifest: ReleaseManifest;
  readonly signatures: readonly EnvelopeSignature[];
  readonly log_proof: string;
  readonly rotation_chain?: readonly SignedKeyRotation[];
}

export interface ReleaseKeySet {
  readonly keys: ReadonlyMap<string, HybridPublicKey>;
  readonly threshold: number;
  readonly rotationSerial: number;
}

export interface TrustAnchors {
  /** Base64-encoded hybridsig release signing public keys pinned in KyVerify. */
  readonly releasePublicKeysBase64: readonly string[];
  /** Signature threshold required over release manifests (1 at launch, 2 later). */
  readonly releaseSignatureThreshold: number;
  /** Whether these trust anchors are official Ky release keys (governs Krotri report eligibility). */
  readonly isOfficialKyTrustAnchor: boolean;
  /** Sigsum log and witness pins. */
  readonly sigsum: SigsumTrustPolicy;
  /** Built-in sequence floor per `${app}:${channel}` embedded at package build time. */
  readonly builtinFloors: Readonly<Record<string, number>>;
}

export interface VerifiedRelease {
  readonly manifest: ReleaseManifest;
  readonly canonicalBytes: Uint8Array;
  readonly normalizedCsp: string;
  readonly scriptHashes: readonly string[];
  readonly verifiedKeyIds: readonly string[];
  readonly validWitnessCount: number;
  readonly officialKyRelease: boolean;
  readonly newFloor: number;
}

export type ManifestVerifyFailureKind =
  | "malformed-manifest"
  | "invalid-csp"
  | "invalid-rotation"
  | "invalid-signature"
  | "invalid-sigsum-proof"
  | "origin-app-mismatch"
  | "rollback-below-floor";

export type VerifyEnvelopeResult =
  | { readonly ok: true; readonly verified: VerifiedRelease }
  | {
      readonly ok: false;
      readonly kind: ManifestVerifyFailureKind;
      readonly reason: string;
      /**
       * If the envelope was cryptographically authentic (signature + Sigsum valid)
       * but failed rollback, we still surface any higher min_sequence floor so callers
       * keep their floor monotonically non-decreasing.
       */
      readonly observedFloor?: number;
      readonly sequence?: number;
      readonly effectiveFloor?: number;
    };

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

export function isValidManifestPath(path: string): boolean {
  if (path.length === 0 || path.length > 512) {
    return false;
  }
  if (!path.startsWith("/")) {
    return false;
  }
  if (path.includes("?") || path.includes("#") || path.includes("\\") || hasControlChars(path)) {
    return false;
  }
  const segments = path.split("/");
  for (const seg of segments) {
    if (seg === ".." || seg === ".") {
      return false;
    }
  }
  return true;
}

function validateHashMap(
  raw: unknown,
  maxEntries: number,
  requireNonEmpty: boolean,
): Record<string, string> | null {
  if (!isPlainRecord(raw)) {
    return null;
  }
  const entries = Object.entries(raw);
  if (requireNonEmpty && entries.length === 0) {
    return null;
  }
  if (entries.length > maxEntries) {
    return null;
  }
  const out: Record<string, string> = {};
  for (const [path, hash] of entries) {
    if (!isValidManifestPath(path)) {
      return null;
    }
    if (typeof hash !== "string" || !isValidSriSha384(hash)) {
      return null;
    }
    out[path] = hash;
  }
  return out;
}

const ALLOWED_MANIFEST_KEYS = new Set([
  "type",
  "app",
  "version",
  "channel",
  "sequence",
  "min_sequence",
  "source",
  "documents",
  "files",
  "csp",
  "created",
]);

export function parseReleaseManifest(raw: unknown): ReleaseManifest | null {
  if (!isPlainRecord(raw)) {
    return null;
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_MANIFEST_KEYS.has(key)) {
      return null;
    }
  }

  const type = raw["type"];
  const app = raw["app"];
  const version = raw["version"];
  const channel = raw["channel"];
  const sequence = raw["sequence"];
  const minSequence = raw["min_sequence"];
  const source = raw["source"];
  const documentsRaw = raw["documents"];
  const filesRaw = raw["files"];
  const csp = raw["csp"];
  const created = raw["created"];

  if (type !== RELEASE_MANIFEST_TYPE) {
    return null;
  }
  if (!isKyAppId(app) || !isReleaseChannel(channel)) {
    return null;
  }
  if (typeof version !== "string" || !VERSION_RE.test(version)) {
    return null;
  }
  if (
    typeof sequence !== "number" ||
    !Number.isSafeInteger(sequence) ||
    sequence < 1
  ) {
    return null;
  }
  if (
    typeof minSequence !== "number" ||
    !Number.isSafeInteger(minSequence) ||
    minSequence < 1 ||
    minSequence > sequence
  ) {
    return null;
  }
  if (!isPlainRecord(source)) {
    return null;
  }
  const sourceKeys = Object.keys(source);
  if (sourceKeys.length !== 2) {
    return null;
  }
  const repo = source["repo"];
  const commit = source["commit"];
  if (typeof repo !== "string" || !REPO_RE.test(repo)) {
    return null;
  }
  if (typeof commit !== "string" || !COMMIT_HEX_RE.test(commit)) {
    return null;
  }
  if (typeof csp !== "string" || csp.length === 0) {
    return null;
  }
  if (typeof created !== "string" || !ISO_UTC_RE.test(created)) {
    return null;
  }

  const documents = validateHashMap(documentsRaw, MAX_DOCUMENTS_PER_MANIFEST, true);
  const files = validateHashMap(filesRaw, MAX_FILES_PER_MANIFEST, true);
  if (documents === null || files === null) {
    return null;
  }

  return {
    type: RELEASE_MANIFEST_TYPE,
    app,
    version,
    channel,
    sequence,
    min_sequence: minSequence,
    source: { repo, commit },
    documents,
    files,
    csp,
    created,
  };
}

function parseSignatureList(raw: unknown): EnvelopeSignature[] | null {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 16) {
    return null;
  }
  const out: EnvelopeSignature[] = [];
  for (const item of raw) {
    if (!isPlainRecord(item)) {
      return null;
    }
    const keys = Object.keys(item);
    if (keys.length !== 2) {
      return null;
    }
    const keyId = item["key_id"];
    const sig = item["sig"];
    if (typeof keyId !== "string" || keyId.length === 0 || keyId.length > 128) {
      return null;
    }
    if (typeof sig !== "string" || sig.length === 0 || sig.length > 8192) {
      return null;
    }
    out.push({ key_id: keyId, sig });
  }
  return out;
}

function parseKeyRotation(raw: unknown): SignedKeyRotation | null {
  if (!isPlainRecord(raw)) {
    return null;
  }
  const stmtRaw = raw["statement"];
  const oldSigs = parseSignatureList(raw["old_signatures"]);
  const newSigs = parseSignatureList(raw["new_signatures"]);
  const logProof = raw["log_proof"];
  if (!isPlainRecord(stmtRaw) || oldSigs === null || newSigs === null || typeof logProof !== "string") {
    return null;
  }
  const allowedStmtKeys = new Set(["type", "serial", "new_keys", "new_threshold", "created"]);
  for (const k of Object.keys(stmtRaw)) {
    if (!allowedStmtKeys.has(k)) {
      return null;
    }
  }
  if (stmtRaw["type"] !== ROTATION_STATEMENT_TYPE) {
    return null;
  }
  const serial = stmtRaw["serial"];
  const newKeysRaw = stmtRaw["new_keys"];
  const newThreshold = stmtRaw["new_threshold"];
  const created = stmtRaw["created"];
  if (typeof serial !== "number" || !Number.isSafeInteger(serial) || serial < 1) {
    return null;
  }
  if (!Array.isArray(newKeysRaw) || newKeysRaw.length === 0 || newKeysRaw.length > 8) {
    return null;
  }
  const newKeys: string[] = [];
  for (const k of newKeysRaw) {
    if (typeof k !== "string" || k.length === 0 || k.length > 4096) {
      return null;
    }
    newKeys.push(k);
  }
  if (
    typeof newThreshold !== "number" ||
    !Number.isSafeInteger(newThreshold) ||
    newThreshold < 1 ||
    newThreshold > newKeys.length
  ) {
    return null;
  }
  if (typeof created !== "string" || !ISO_UTC_RE.test(created)) {
    return null;
  }
  return {
    statement: {
      type: ROTATION_STATEMENT_TYPE,
      serial,
      new_keys: newKeys,
      new_threshold: newThreshold,
      created,
    },
    old_signatures: oldSigs,
    new_signatures: newSigs,
    log_proof: logProof,
  };
}

export function parseSignedReleaseEnvelope(raw: unknown): SignedReleaseEnvelope | null {
  if (!isPlainRecord(raw)) {
    return null;
  }
  const allowed = new Set(["manifest", "signatures", "log_proof", "rotation_chain"]);
  for (const k of Object.keys(raw)) {
    if (!allowed.has(k)) {
      return null;
    }
  }
  const manifest = parseReleaseManifest(raw["manifest"]);
  const signatures = parseSignatureList(raw["signatures"]);
  const logProof = raw["log_proof"];
  if (manifest === null || signatures === null || typeof logProof !== "string" || logProof.length === 0) {
    return null;
  }
  let rotationChain: SignedKeyRotation[] | undefined;
  if (raw["rotation_chain"] !== undefined) {
    if (!Array.isArray(raw["rotation_chain"]) || raw["rotation_chain"].length > MAX_ROTATION_CHAIN_LENGTH) {
      return null;
    }
    rotationChain = [];
    for (const item of raw["rotation_chain"]) {
      const parsed = parseKeyRotation(item);
      if (parsed === null) {
        return null;
      }
      rotationChain.push(parsed);
    }
  }
  return rotationChain !== undefined
    ? { manifest, signatures, log_proof: logProof, rotation_chain: rotationChain }
    : { manifest, signatures, log_proof: logProof };
}

async function buildInitialKeySet(anchors: TrustAnchors): Promise<ReleaseKeySet | null> {
  if (
    anchors.releasePublicKeysBase64.length === 0 ||
    anchors.releaseSignatureThreshold < 1 ||
    anchors.releaseSignatureThreshold > anchors.releasePublicKeysBase64.length
  ) {
    return null;
  }
  const keys = new Map<string, HybridPublicKey>();
  for (const b64 of anchors.releasePublicKeysBase64) {
    const raw = base64ToBytes(b64);
    if (raw === null) {
      return null;
    }
    const parsed = await parseHybridPublicKey(raw);
    if (parsed === null) {
      return null;
    }
    keys.set(parsed.id, parsed);
  }
  if (keys.size < anchors.releaseSignatureThreshold) {
    return null;
  }
  return { keys, threshold: anchors.releaseSignatureThreshold, rotationSerial: 0 };
}

async function buildSubmitterMap(
  keys: ReadonlyMap<string, HybridPublicKey>,
): Promise<Map<string, Uint8Array>> {
  const out = new Map<string, Uint8Array>();
  for (const pk of keys.values()) {
    const kh = bytesToHex(await sha256(pk.ed25519));
    out.set(kh, pk.ed25519);
  }
  return out;
}

async function verifyThresholdSignatures(params: {
  readonly keySet: ReadonlyMap<string, HybridPublicKey>;
  readonly threshold: number;
  readonly domain: string;
  readonly message: Uint8Array;
  readonly signatures: readonly EnvelopeSignature[];
}): Promise<string[] | null> {
  const { keySet, threshold, domain, message, signatures } = params;
  const verifiedIds = new Set<string>();
  for (const entry of signatures) {
    if (verifiedIds.has(entry.key_id)) {
      continue;
    }
    const pubKey = keySet.get(entry.key_id);
    if (pubKey === undefined) {
      continue;
    }
    const sigBytes = base64ToBytes(entry.sig);
    if (sigBytes === null) {
      continue;
    }
    const valid = await verifyHybridSignature({
      publicKey: pubKey,
      label: domain,
      message,
      signature: sigBytes,
    });
    if (valid) {
      verifiedIds.add(entry.key_id);
    }
  }
  if (verifiedIds.size < threshold) {
    return null;
  }
  return [...verifiedIds];
}

async function applyRotationChain(
  initial: ReleaseKeySet,
  chain: readonly SignedKeyRotation[],
  sigsumPolicy: SigsumTrustPolicy,
): Promise<{ readonly ok: true; readonly keySet: ReleaseKeySet } | { readonly ok: false; readonly reason: string }> {
  let current = initial;
  for (const rot of chain) {
    if (rot.statement.serial !== current.rotationSerial + 1) {
      return { ok: false, reason: "rotation-serial-not-contiguous" };
    }
    const stmtBytes = canonicalizeJsonBytes(rot.statement);

    // 1. Old key set must sign the rotation statement meeting the old threshold.
    const oldVerified = await verifyThresholdSignatures({
      keySet: current.keys,
      threshold: current.threshold,
      domain: ROTATION_SIGNATURE_DOMAIN,
      message: stmtBytes,
      signatures: rot.old_signatures,
    });
    if (oldVerified === null) {
      return { ok: false, reason: "rotation-old-key-signature-invalid" };
    }

    // 2. Parse all new keys and require proof of possession from EVERY new key.
    const nextKeys = new Map<string, HybridPublicKey>();
    for (const b64 of rot.statement.new_keys) {
      const raw = base64ToBytes(b64);
      if (raw === null) {
        return { ok: false, reason: "rotation-invalid-new-key" };
      }
      const parsed = await parseHybridPublicKey(raw);
      if (parsed === null || nextKeys.has(parsed.id)) {
        return { ok: false, reason: "rotation-duplicate-or-malformed-new-key" };
      }
      nextKeys.set(parsed.id, parsed);
    }
    if (rot.statement.new_threshold > nextKeys.size) {
      return { ok: false, reason: "rotation-threshold-exceeds-keys" };
    }

    const popVerified = await verifyThresholdSignatures({
      keySet: nextKeys,
      threshold: nextKeys.size, // EVERY new key must prove possession
      domain: ROTATION_SIGNATURE_DOMAIN,
      message: stmtBytes,
      signatures: rot.new_signatures,
    });
    if (popVerified === null) {
      return { ok: false, reason: "rotation-missing-new-key-proof-of-possession" };
    }

    // 3. Rotation statement must be logged in Sigsum by the old key set.
    const submitterKeys = await buildSubmitterMap(current.keys);
    const sigsumRes = await verifySigsumProof({
      proofText: rot.log_proof,
      messageBytes: stmtBytes,
      authorizedSubmitterEd25519Keys: submitterKeys,
      trustPolicy: sigsumPolicy,
    });
    if (!sigsumRes.ok) {
      return { ok: false, reason: `rotation-sigsum:${sigsumRes.reason}` };
    }

    current = {
      keys: nextKeys,
      threshold: rot.statement.new_threshold,
      rotationSerial: rot.statement.serial,
    };
  }
  return { ok: true, keySet: current };
}

export function floorKey(app: KyAppId, channel: ReleaseChannel): string {
  return `${app}:${channel}`;
}

/**
 * Full verification pipeline for a raw, untrusted release envelope.
 */
export async function verifyReleaseEnvelope(params: {
  readonly rawEnvelope: unknown;
  readonly expectedApp: KyAppId;
  readonly expectedChannel: ReleaseChannel;
  readonly trustAnchors: TrustAnchors;
  readonly storedFloor: number;
}): Promise<VerifyEnvelopeResult> {
  const { rawEnvelope, expectedApp, expectedChannel, trustAnchors, storedFloor } = params;

  const envelope = parseSignedReleaseEnvelope(rawEnvelope);
  if (envelope === null) {
    return { ok: false, kind: "malformed-manifest", reason: "envelope-schema-invalid" };
  }

  const { manifest } = envelope;

  // Validate CSP against KyVerify's base policy before trusting anything.
  const cspCheck = validateManifestCsp(manifest.csp, manifest.files);
  if (!cspCheck.ok) {
    return { ok: false, kind: "invalid-csp", reason: cspCheck.reason };
  }

  // Resolve pinned key set (and verify any chained key rotations).
  let activeKeySet = await buildInitialKeySet(trustAnchors);
  if (activeKeySet === null) {
    return { ok: false, kind: "invalid-signature", reason: "invalid-trust-anchors" };
  }
  if (envelope.rotation_chain !== undefined && envelope.rotation_chain.length > 0) {
    const rotRes = await applyRotationChain(
      activeKeySet,
      envelope.rotation_chain,
      trustAnchors.sigsum,
    );
    if (!rotRes.ok) {
      return { ok: false, kind: "invalid-rotation", reason: rotRes.reason };
    }
    activeKeySet = rotRes.keySet;
  }

  // Canonicalize manifest via RFC 8785 JCS.
  let canonicalBytes: Uint8Array;
  try {
    canonicalBytes = canonicalizeJsonBytes(manifest);
  } catch {
    return { ok: false, kind: "malformed-manifest", reason: "jcs-canonicalization-failed" };
  }

  // Verify hybridsig threshold signatures under domain "kyverify-release-v1".
  const verifiedKeyIds = await verifyThresholdSignatures({
    keySet: activeKeySet.keys,
    threshold: activeKeySet.threshold,
    domain: RELEASE_SIGNATURE_DOMAIN,
    message: canonicalBytes,
    signatures: envelope.signatures,
  });
  if (verifiedKeyIds === null) {
    return { ok: false, kind: "invalid-signature", reason: "release-signature-threshold-unmet" };
  }

  // Verify Sigsum v2 transparency log inclusion proof + witness cosignatures.
  const submitterKeys = await buildSubmitterMap(activeKeySet.keys);
  const sigsumRes = await verifySigsumProof({
    proofText: envelope.log_proof,
    messageBytes: canonicalBytes,
    authorizedSubmitterEd25519Keys: submitterKeys,
    trustPolicy: trustAnchors.sigsum,
  });
  if (!sigsumRes.ok) {
    return { ok: false, kind: "invalid-sigsum-proof", reason: sigsumRes.reason };
  }

  // Origin/app/channel binding: a valid manifest for another app or channel is refused.
  if (manifest.app !== expectedApp || manifest.channel !== expectedChannel) {
    return {
      ok: false,
      kind: "origin-app-mismatch",
      reason: `expected ${expectedApp}/${expectedChannel}, got ${manifest.app}/${manifest.channel}`,
    };
  }

  // Rollback floor check: sequence must be >= max(builtinFloor, storedFloor, manifest.min_sequence).
  const key = floorKey(expectedApp, expectedChannel);
  const builtinFloor = trustAnchors.builtinFloors[key] ?? 0;
  const effectiveFloor = Math.max(builtinFloor, storedFloor);
  const updatedFloor = Math.max(effectiveFloor, manifest.min_sequence);

  if (manifest.sequence < effectiveFloor) {
    return {
      ok: false,
      kind: "rollback-below-floor",
      reason: `sequence ${manifest.sequence} is below rollback floor ${effectiveFloor}`,
      observedFloor: updatedFloor,
      sequence: manifest.sequence,
      effectiveFloor,
    };
  }

  return {
    ok: true,
    verified: {
      manifest,
      canonicalBytes,
      normalizedCsp: cspCheck.normalizedCsp,
      scriptHashes: cspCheck.scriptHashes,
      verifiedKeyIds,
      validWitnessCount: sigsumRes.validWitnessCount,
      officialKyRelease: trustAnchors.isOfficialKyTrustAnchor,
      newFloor: updatedFloor,
    },
  };
}

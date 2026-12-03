/**
 * Pinned trust anchors and endpoints for Krotri Verify (KyVerify).
 *
 * IMPORTANT: No private keys exist in this repository. Production release
 * signing public keys, Sigsum log/witness public keys, and reports.krotri.app
 * HPKE public keys + SPKI hashes are populated by the owner at release time
 * from offline key ceremonies. Until populated, verification fails closed
 * (empty pin sets verify nothing).
 *
 * Automated tests inject explicitly marked test-only TrustAnchors from
 * tests/fixtures/test-keys.ts.
 */

import { hexToBytes } from "../core/bytes.js";
import type { TrustAnchors } from "../core/manifest.js";

/** A 32-byte Ed25519 key from hex, as `kyverify-release pins` prints it. */
export function hexKey(hex: string): Uint8Array {
  const key = hexToBytes(hex, 32);
  if (key === null) {
    throw new Error(`pins: ${hex} is not a 32-byte hex key`);
  }
  return key;
}

export const ZENTRI_REPORT_ENDPOINT = "https://reports.krotri.app/v1/report";

export const RELEASE_FEED_BASE_URL =
  "https://raw.githubusercontent.com/Busnes-app/kyverify-releases/main/releases";

export interface PinnedReportKey {
  readonly keyId: string;
  /** Standard base64-encoded 32-byte X25519 HPKE public key. */
  readonly publicKeyBase64: string;
}

export interface ReportEndpointPins {
  readonly endpointUrl: string;
  readonly primaryKey: PinnedReportKey | null;
  readonly backupKey: PinnedReportKey | null;
  /** Pinned base64 SHA-256 SPKI digests for Firefox webRequest.getSecurityInfo checks. */
  readonly spkiSha256Pins: readonly string[];
}

// REAL KEY GOES HERE: the owner fills releasePublicKeysBase64 and sigsum from
// `kyverify-release pins` after the offline ceremony
// (docs/runbooks/release-key-ceremony.md). Empty pins verify nothing.
export const DEFAULT_TRUST_ANCHORS: TrustAnchors = {
  releasePublicKeysBase64: [],
  releaseSignatureThreshold: 1,
  isOfficialKyTrustAnchor: true,
  sigsum: {
    logPublicKeys: new Map(),
    witnessPublicKeys: new Map(),
    witnessThreshold: 2,
  },
  builtinFloors: {
    "kydrive-web:stable": 1,
    "kypost-web:stable": 1,
    "kymessages-web:stable": 1,
    "kynotes-web:stable": 1,
  },
};

export const DEFAULT_REPORT_ENDPOINT_PINS: ReportEndpointPins = {
  endpointUrl: ZENTRI_REPORT_ENDPOINT,
  primaryKey: null,
  backupKey: null,
  spkiSha256Pins: [],
};

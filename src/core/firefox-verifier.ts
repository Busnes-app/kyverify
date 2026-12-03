/**
 * Pure Firefox response-body verification logic (spec §3, "Firefox: hash every
 * byte, and enforce the same CSP").
 *
 * Called from src/background/firefox-filter.ts inside webRequest.filterResponseData
 * BEFORE the page receives any byte of the response.
 */

import { PRODUCT_NAME } from "../config/brand.js";
import { sriSha384, utf8ToBytes } from "./bytes.js";
import type { ReleaseManifest } from "./manifest.js";
import { sanitizeResourcePath } from "./report.js";

export type CheckedResourceType =
  | "main_frame"
  | "sub_frame"
  | "script"
  | "stylesheet"
  | "font"
  | "object"
  | "wasm"
  | "worker";

const BLOCKED_HTML_STUB = utf8ToBytes(
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Blocked by ${PRODUCT_NAME}</title></head><body><h1>Blocked by ${PRODUCT_NAME}</h1><p>This page did not match a signed, publicly logged release. Open the ${PRODUCT_NAME} shield in your toolbar for details.</p></body></html>`,
);
const BLOCKED_TEXT_STUB = utf8ToBytes(`/* Blocked by ${PRODUCT_NAME} */\n`);
const BLOCKED_EMPTY_STUB = new Uint8Array(0);

export const MAX_FILTERED_RESPONSE_BYTES = 32 * 1024 * 1024; // 32 MiB cap

export function classifyResourceType(
  webRequestType: string,
  urlPath: string,
): CheckedResourceType | null {
  const cleanPath = sanitizeResourcePath(urlPath).toLowerCase();
  if (cleanPath.endsWith(".wasm")) {
    return "wasm";
  }
  switch (webRequestType) {
    case "main_frame":
      return "main_frame";
    case "sub_frame":
      return "sub_frame";
    case "script":
      return "script";
    case "stylesheet":
      return "stylesheet";
    case "font":
      return "font";
    case "object":
    case "object_subrequest":
      return "object";
    case "worker":
    case "shared_worker":
    case "service_worker":
      return "worker";
    default:
      return null;
  }
}

export function stubForResourceType(resourceType: CheckedResourceType): Uint8Array {
  if (resourceType === "main_frame" || resourceType === "sub_frame") {
    return BLOCKED_HTML_STUB;
  }
  if (resourceType === "script" || resourceType === "stylesheet" || resourceType === "worker") {
    return BLOCKED_TEXT_STUB;
  }
  return BLOCKED_EMPTY_STUB;
}

export type FirefoxResponseDecision =
  | {
      readonly allow: true;
      readonly path: string;
      readonly observedHash: string;
      readonly matchedManifest: ReleaseManifest;
    }
  | {
      readonly allow: false;
      readonly kind: "hash-mismatch" | "unlisted-path" | "missing-manifest" | "csp-violation";
      readonly path: string;
      readonly expectedHash?: string;
      readonly observedHash?: string;
      readonly reason: string;
      readonly stubBytes: Uint8Array;
    };

export function lookupExpectedHash(
  manifest: ReleaseManifest,
  resourceType: CheckedResourceType,
  path: string,
): string | undefined {
  if (resourceType === "main_frame" || resourceType === "sub_frame") {
    const direct = manifest.documents[path];
    if (direct !== undefined) {
      return direct;
    }
    if (path === "/") {
      return manifest.documents["/index.html"];
    }
    return undefined;
  }
  return manifest.files[path];
}

/**
 * Verify a complete buffered HTTP response body against the accepted verified
 * manifests for an enrolled origin.
 */
export async function verifyFirefoxResponseBody(params: {
  readonly resourceType: CheckedResourceType;
  readonly rawUrl: string;
  readonly bodyBytes: Uint8Array;
  readonly acceptedManifests: readonly ReleaseManifest[];
}): Promise<FirefoxResponseDecision> {
  const path = sanitizeResourcePath(params.rawUrl);
  const stubBytes = stubForResourceType(params.resourceType);

  // Workers and objects are unconditionally forbidden on verified pages (spec §1, §3).
  if (params.resourceType === "worker" || params.resourceType === "object") {
    return {
      allow: false,
      kind: "csp-violation",
      path,
      reason: `forbidden-resource-type:${params.resourceType}`,
      stubBytes,
    };
  }

  if (params.acceptedManifests.length === 0) {
    return {
      allow: false,
      kind: "missing-manifest",
      path,
      reason: "no-verified-manifest-for-origin",
      stubBytes,
    };
  }

  if (params.bodyBytes.byteLength > MAX_FILTERED_RESPONSE_BYTES) {
    return {
      allow: false,
      kind: "hash-mismatch",
      path,
      reason: "response-exceeds-size-cap",
      stubBytes,
    };
  }

  const observedHash = await sriSha384(params.bodyBytes);

  let firstExpected: string | undefined;
  for (const manifest of params.acceptedManifests) {
    const expected = lookupExpectedHash(manifest, params.resourceType, path);
    if (expected === undefined) {
      continue;
    }
    if (firstExpected === undefined) {
      firstExpected = expected;
    }
    if (expected === observedHash) {
      return {
        allow: true,
        path,
        observedHash,
        matchedManifest: manifest,
      };
    }
  }

  if (firstExpected !== undefined) {
    return {
      allow: false,
      kind: "hash-mismatch",
      path,
      expectedHash: firstExpected,
      observedHash,
      reason: `sha384 mismatch for ${path}`,
      stubBytes,
    };
  }

  return {
    allow: false,
    kind: "unlisted-path",
    path,
    observedHash,
    reason: `unlisted ${params.resourceType} path ${path}`,
    stubBytes,
  };
}

/**
 * Pure check used by Chrome/Edge webRequest observer to flag requests for
 * executable script paths not listed in any accepted verified manifest.
 */
export function isPathListedInManifests(
  resourceType: CheckedResourceType,
  rawUrl: string,
  acceptedManifests: readonly ReleaseManifest[],
): boolean {
  if (resourceType === "worker" || resourceType === "object") {
    return false;
  }
  const path = sanitizeResourcePath(rawUrl);
  for (const manifest of acceptedManifests) {
    if (lookupExpectedHash(manifest, resourceType, path) !== undefined) {
      return true;
    }
  }
  return false;
}

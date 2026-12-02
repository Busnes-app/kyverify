/**
 * Mismatch records, minimal opt-in Zentri report construction, URL sanitization,
 * official-release eligibility, and per-browser rate limiting (spec §3, §4, §11).
 */

import {
  isBuiltinHostedOrigin,
  normalizeHttpsOrigin,
  type KyAppId,
  type ReleaseChannel,
} from "../config/origins.js";
import { bytesToBase64Url, randomBytes, utf8ToBytes } from "./bytes.js";
import type { SupportedBrowserKind } from "./copy.js";
import type { ManagedConfig } from "./managed-config.js";

export type MismatchKind =
  | "hash-mismatch"
  | "csp-violation"
  | "unlisted-path"
  | "service-worker-controlled"
  | "missing-manifest"
  | "malformed-manifest"
  | "invalid-signature"
  | "invalid-sigsum-proof"
  | "invalid-csp"
  | "origin-app-mismatch"
  | "rollback-below-floor";

export type ZentriReportPreference = "ask" | "always" | "never";

export interface MismatchResource {
  readonly path: string;
  readonly expected?: string;
  readonly observed?: string;
}

export interface LocalMismatchRecord {
  readonly id: string;
  readonly origin: string;
  readonly app: KyAppId;
  readonly channel: ReleaseChannel;
  readonly releaseVersion: string | null;
  readonly sequence: number | null;
  readonly kind: MismatchKind;
  readonly resources: readonly MismatchResource[];
  readonly detail: string;
  readonly officialKyRelease: boolean;
  readonly createdAt: string; // ISO UTC — kept local & for Enterprise only, NEVER sent to Zentri.me
  readonly enterpriseSent: boolean;
  readonly zentriStatus: "not-offered" | "pending-ask" | "sent" | "declined" | "rate-limited" | "failed";
}

/**
 * Exact minimal payload sent to https://reports.zentri.me when the user opts in (spec §3).
 * Left out by construction: user ID, account, org, device, cookies, tokens,
 * page content, file names beyond URL path, time of day, and stable install ID.
 */
export interface ZentriReportPayload {
  readonly type: "kyverify-report/1";
  readonly report_id: string;
  readonly origin: string;
  readonly app: KyAppId;
  readonly channel: ReleaseChannel;
  readonly sequence: number;
  readonly kind: MismatchKind;
  readonly resources: readonly MismatchResource[];
  readonly kyverify_version: string;
  readonly browser: {
    readonly name: SupportedBrowserKind;
    readonly version: string; // major version ONLY
  };
}

export const ZENTRI_REPORT_MAX_BYTES = 4096;
export const RATE_LIMIT_WINDOW_MS = 24 * 60 * 60 * 1000;
export const RATE_LIMIT_MAX_PER_ORIGIN_RELEASE = 1;
export const RATE_LIMIT_MAX_TOTAL = 5;

export interface RateLimitEntry {
  readonly key: string; // `${origin}|${app}|${channel}|${sequence}`
  readonly sentAtMs: number;
}

/**
 * Strip scheme, host, query string, and fragment from any URL or path string,
 * returning only the pathname starting with `/`.
 * Prevents query strings (tokens/user data) and fragments (KyDrive guest keys)
 * from ever entering a mismatch record or Zentri report (spec §3).
 */
export function sanitizeResourcePath(rawUrlOrPath: string): string {
  if (rawUrlOrPath.length === 0) {
    return "/";
  }
  // Cut fragment and query even if URL parsing fails.
  const withoutHash = rawUrlOrPath.split("#", 1)[0] ?? "";
  const withoutQuery = withoutHash.split("?", 1)[0] ?? "";

  try {
    const parsed = new URL(withoutQuery, "https://placeholder.invalid");
    const pathname = parsed.pathname.length > 0 ? parsed.pathname : "/";
    return pathname.slice(0, 512);
  } catch {
    const cleaned = withoutQuery.startsWith("/") ? withoutQuery : `/${withoutQuery}`;
    return cleaned.slice(0, 512);
  }
}

/**
 * Extract major browser version digits only (e.g., "151.0.4" -> "151").
 */
export function extractMajorVersion(rawVersion: string): string {
  const match = /^(\d{1,5})/.exec(rawVersion.trim());
  return match !== null && match[1] !== undefined ? match[1] : "0";
}

export function generateReportId(): string {
  // 128 random bits, base64url (22 characters). Fresh per report.
  return bytesToBase64Url(randomBytes(16));
}

/**
 * Determine whether the Zentri report option may be offered for a mismatch (spec §3):
 * - NEVER when managed config sets zentri_reports: "off".
 * - NEVER for rollback-below-floor (Enterprise running older release).
 * - Offered when expected release is an official Ky release manifest.
 * - For missing/malformed manifest (no official release to compare with):
 *   offered ONLY on built-in hosted Zentri origins, with sequence = highestSeenSequence.
 */
export function isEligibleForZentriReport(params: {
  readonly record: LocalMismatchRecord;
  readonly managedConfig: ManagedConfig;
  readonly highestSeenSequence: number | null;
}): { readonly eligible: true; readonly sequence: number } | { readonly eligible: false; readonly reason: string } {
  const { record, managedConfig, highestSeenSequence } = params;

  if (managedConfig.zentri_reports === "off") {
    return { eligible: false, reason: "managed-disabled" };
  }
  if (record.kind === "rollback-below-floor") {
    return { eligible: false, reason: "outdated-release-not-tampering" };
  }

  if (record.officialKyRelease && record.sequence !== null && record.sequence >= 1) {
    return { eligible: true, sequence: record.sequence };
  }

  if (
    (record.kind === "missing-manifest" || record.kind === "malformed-manifest") &&
    isBuiltinHostedOrigin(record.origin)
  ) {
    const seq = record.sequence ?? highestSeenSequence ?? 0;
    return { eligible: true, sequence: seq };
  }

  return { eligible: false, reason: "not-official-ky-release" };
}

export function buildZentriReportPayload(params: {
  readonly record: LocalMismatchRecord;
  readonly sequence: number;
  readonly kyverifyVersion: string;
  readonly browserName: SupportedBrowserKind;
  readonly browserVersion: string;
}): ZentriReportPayload | null {
  const normalizedOrigin = normalizeHttpsOrigin(params.record.origin);
  if (normalizedOrigin === null) {
    return null;
  }

  const sanitizedResources: MismatchResource[] = [];
  for (const res of params.record.resources.slice(0, 16)) {
    const item: { path: string; expected?: string; observed?: string } = {
      path: sanitizeResourcePath(res.path),
    };
    if (res.expected !== undefined && res.expected.length > 0) {
      item.expected = res.expected.slice(0, 128);
    }
    if (res.observed !== undefined && res.observed.length > 0) {
      item.observed = res.observed.slice(0, 128);
    }
    sanitizedResources.push(item);
  }

  const payload: ZentriReportPayload = {
    type: "kyverify-report/1",
    report_id: generateReportId(),
    origin: normalizedOrigin,
    app: params.record.app,
    channel: params.record.channel,
    sequence: params.sequence,
    kind: params.record.kind,
    resources: sanitizedResources,
    kyverify_version: params.kyverifyVersion.slice(0, 32),
    browser: {
      name: params.browserName,
      version: extractMajorVersion(params.browserVersion),
    },
  };

  // Enforce endpoint 4 KiB size cap.
  if (utf8ToBytes(JSON.stringify(payload)).byteLength > ZENTRI_REPORT_MAX_BYTES) {
    // Trim resources down until it fits, or fail closed if still too big.
    const trimmed: ZentriReportPayload = {
      ...payload,
      resources: sanitizedResources.slice(0, 4),
    };
    if (utf8ToBytes(JSON.stringify(trimmed)).byteLength > ZENTRI_REPORT_MAX_BYTES) {
      return null;
    }
    return trimmed;
  }

  return payload;
}

export function makeRateLimitKey(
  origin: string,
  app: KyAppId,
  channel: ReleaseChannel,
  sequence: number,
): string {
  return `${origin}|${app}|${channel}|${sequence}`;
}

export function pruneRateLimitHistory(
  history: readonly RateLimitEntry[],
  nowMs: number,
): RateLimitEntry[] {
  const cutoff = nowMs - RATE_LIMIT_WINDOW_MS;
  return history.filter((entry) => entry.sentAtMs > cutoff && entry.sentAtMs <= nowMs + 60_000);
}

export function checkZentriRateLimit(params: {
  readonly history: readonly RateLimitEntry[];
  readonly origin: string;
  readonly app: KyAppId;
  readonly channel: ReleaseChannel;
  readonly sequence: number;
  readonly nowMs: number;
}): { readonly allowed: true; readonly pruned: RateLimitEntry[] } | { readonly allowed: false; readonly reason: "per-origin-release" | "daily-total"; readonly pruned: RateLimitEntry[] } {
  const pruned = pruneRateLimitHistory(params.history, params.nowMs);
  if (pruned.length >= RATE_LIMIT_MAX_TOTAL) {
    return { allowed: false, reason: "daily-total", pruned };
  }
  const key = makeRateLimitKey(params.origin, params.app, params.channel, params.sequence);
  let sameCount = 0;
  for (const item of pruned) {
    if (item.key === key) {
      sameCount += 1;
    }
  }
  if (sameCount >= RATE_LIMIT_MAX_PER_ORIGIN_RELEASE) {
    return { allowed: false, reason: "per-origin-release", pruned };
  }
  return { allowed: true, pruned };
}

export function recordZentriReportSent(params: {
  readonly history: readonly RateLimitEntry[];
  readonly origin: string;
  readonly app: KyAppId;
  readonly channel: ReleaseChannel;
  readonly sequence: number;
  readonly nowMs: number;
}): RateLimitEntry[] {
  const pruned = pruneRateLimitHistory(params.history, params.nowMs);
  return [
    ...pruned,
    {
      key: makeRateLimitKey(params.origin, params.app, params.channel, params.sequence),
      sentAtMs: params.nowMs,
    },
  ];
}

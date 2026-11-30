/**
 * Enterprise managed browser configuration parser and validator (spec §5, §3).
 *
 * Exact managed policy keys (spec §5):
 * - origins: Enterprise install origins and their apps
 * - require_verified: boolean (refuse key operations for unverified tabs)
 * - require_unlock_passphrase: boolean (owner Q8)
 * - steward_fingerprint: string (steward spec §10 managed pin)
 * - report_endpoint: string (HTTPS URL for Enterprise mismatch reports)
 * - zentri_reports: "off" (removes Zentri reporting option; NEVER forces it on)
 */

import {
  isKyAppId,
  isReleaseChannel,
  normalizeHttpsOrigin,
  type EnrolledOrigin,
  type ReleaseChannel,
} from "../config/origins.js";
import { hasControlChars } from "./bytes.js";

export interface ManagedConfig {
  readonly origins: readonly EnrolledOrigin[];
  readonly require_verified: boolean;
  readonly require_unlock_passphrase: boolean;
  readonly steward_fingerprint: string | null;
  readonly report_endpoint: string | null;
  /** Only "off" is valid; managed config can NEVER force Zentri reports on (spec §3). */
  readonly zentri_reports: "off" | null;
  /** Validation warnings for operator diagnostics (never fail-open). */
  readonly warnings: readonly string[];
}

export const EMPTY_MANAGED_CONFIG: ManagedConfig = {
  origins: [],
  require_verified: false,
  require_unlock_passphrase: false,
  steward_fingerprint: null,
  report_endpoint: null,
  zentri_reports: null,
  warnings: [],
};

const FINGERPRINT_RE = /^[a-z0-9+_-]+:[0-9a-f]{64}$/;

/**
 * Validate an Enterprise report endpoint URL.
 * Must be HTTPS, with no embedded credentials or fragment.
 */
export function validateHttpsReportEndpoint(raw: string): string | null {
  if (raw.length === 0 || raw.length > 2048 || /\s/.test(raw) || hasControlChars(raw)) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") {
    return null;
  }
  if (parsed.username !== "" || parsed.password !== "" || parsed.hash !== "") {
    return null;
  }
  if (parsed.hostname.length === 0) {
    return null;
  }
  return parsed.toString();
}

function parseOriginsValue(raw: unknown, warnings: string[]): EnrolledOrigin[] {
  const out: EnrolledOrigin[] = [];
  const seen = new Set<string>();

  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (typeof item !== "object" || item === null || Array.isArray(item)) {
        warnings.push("managed.origins: skipped non-object entry");
        continue;
      }
      const rec = item as Record<string, unknown>;
      const originRaw = rec["origin"];
      const appRaw = rec["app"];
      const channelRaw = rec["channel"] ?? "stable";
      if (typeof originRaw !== "string") {
        warnings.push("managed.origins: skipped entry without string origin");
        continue;
      }
      const normalized = normalizeHttpsOrigin(originRaw);
      if (normalized === null) {
        warnings.push(`managed.origins: rejected invalid HTTPS origin "${originRaw}"`);
        continue;
      }
      if (!isKyAppId(appRaw)) {
        warnings.push(`managed.origins: rejected unknown app for "${normalized}"`);
        continue;
      }
      if (!isReleaseChannel(channelRaw)) {
        warnings.push(`managed.origins: rejected unknown channel for "${normalized}"`);
        continue;
      }
      if (seen.has(normalized)) {
        continue;
      }
      seen.add(normalized);
      out.push({ origin: normalized, app: appRaw, channel: channelRaw, source: "managed" });
    }
    return out;
  }

  if (typeof raw === "object" && raw !== null) {
    for (const [originRaw, value] of Object.entries(raw as Record<string, unknown>)) {
      const normalized = normalizeHttpsOrigin(originRaw);
      if (normalized === null) {
        warnings.push(`managed.origins: rejected invalid HTTPS origin "${originRaw}"`);
        continue;
      }
      let app: unknown;
      let channel: ReleaseChannel = "stable";
      if (typeof value === "string") {
        app = value;
      } else if (typeof value === "object" && value !== null && !Array.isArray(value)) {
        const rec = value as Record<string, unknown>;
        app = rec["app"];
        const ch = rec["channel"] ?? "stable";
        if (!isReleaseChannel(ch)) {
          warnings.push(`managed.origins: rejected unknown channel for "${normalized}"`);
          continue;
        }
        channel = ch;
      } else {
        warnings.push(`managed.origins: invalid entry for "${normalized}"`);
        continue;
      }
      if (!isKyAppId(app)) {
        warnings.push(`managed.origins: rejected unknown app for "${normalized}"`);
        continue;
      }
      if (seen.has(normalized)) {
        continue;
      }
      seen.add(normalized);
      out.push({ origin: normalized, app, channel, source: "managed" });
    }
    return out;
  }

  warnings.push("managed.origins: expected array or object map");
  return out;
}

/**
 * Parse raw data returned from chrome.storage.managed / browser.storage.managed.
 * Invalid values are rejected safely rather than crashing or failing open.
 */
export function parseManagedConfig(raw: unknown): ManagedConfig {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return EMPTY_MANAGED_CONFIG;
  }
  const obj = raw as Record<string, unknown>;
  const warnings: string[] = [];

  const origins = obj["origins"] !== undefined ? parseOriginsValue(obj["origins"], warnings) : [];

  let requireVerified = false;
  if (obj["require_verified"] !== undefined) {
    if (typeof obj["require_verified"] === "boolean") {
      requireVerified = obj["require_verified"];
    } else {
      warnings.push("managed.require_verified: expected boolean");
    }
  }

  let requireUnlockPassphrase = false;
  if (obj["require_unlock_passphrase"] !== undefined) {
    if (typeof obj["require_unlock_passphrase"] === "boolean") {
      requireUnlockPassphrase = obj["require_unlock_passphrase"];
    } else {
      warnings.push("managed.require_unlock_passphrase: expected boolean");
    }
  }

  let stewardFingerprint: string | null = null;
  if (obj["steward_fingerprint"] !== undefined && obj["steward_fingerprint"] !== "") {
    if (
      typeof obj["steward_fingerprint"] === "string" &&
      FINGERPRINT_RE.test(obj["steward_fingerprint"])
    ) {
      stewardFingerprint = obj["steward_fingerprint"];
    } else {
      warnings.push("managed.steward_fingerprint: invalid fingerprint format");
    }
  }

  let reportEndpoint: string | null = null;
  if (obj["report_endpoint"] !== undefined && obj["report_endpoint"] !== "") {
    if (typeof obj["report_endpoint"] === "string") {
      const validated = validateHttpsReportEndpoint(obj["report_endpoint"]);
      if (validated !== null) {
        reportEndpoint = validated;
      } else {
        warnings.push("managed.report_endpoint: must be a valid HTTPS URL");
      }
    } else {
      warnings.push("managed.report_endpoint: expected HTTPS URL string");
    }
  }

  let zentriReports: "off" | null = null;
  if (obj["zentri_reports"] !== undefined) {
    if (obj["zentri_reports"] === "off") {
      zentriReports = "off";
    } else {
      // Spec §3: Managed config can't force reports to Zentri without the user's choice.
      warnings.push('managed.zentri_reports: only "off" is permitted; ignored');
    }
  }

  return {
    origins,
    require_verified: requireVerified,
    require_unlock_passphrase: requireUnlockPassphrase,
    steward_fingerprint: stewardFingerprint,
    report_endpoint: reportEndpoint,
    zentri_reports: zentriReports,
    warnings,
  };
}

/**
 * Typed persistent storage for Zentri.me Verify (storage.local + storage.managed).
 * All data read back from storage is validated at the boundary.
 */

import {
  isKyAppId,
  isReleaseChannel,
  normalizeHttpsOrigin,
  type EnrolledOrigin,
} from "../config/origins.js";
import {
  EMPTY_MANAGED_CONFIG,
  parseManagedConfig,
  type ManagedConfig,
} from "../core/managed-config.js";
import type { SignedReleaseEnvelope } from "../core/manifest.js";
import type {
  LocalMismatchRecord,
  RateLimitEntry,
  ZentriReportPreference,
} from "../core/report.js";
import type { WebExtensionApi } from "../env/webextension.d.ts";

const STORAGE_KEYS = {
  userOrigins: "kyverify.userOrigins",
  floors: "kyverify.floors",
  highestSeen: "kyverify.highestSeen",
  cachedEnvelopes: "kyverify.cachedEnvelopes",
  mismatchRecords: "kyverify.mismatchRecords",
  zentriPreference: "kyverify.zentriPreference",
  zentriRateHistory: "kyverify.zentriRateHistory",
  firstRunDismissed: "kyverify.firstRunDismissed",
} as const;

const MAX_MISMATCH_RECORDS = 100;

export interface PersistedState {
  readonly userOrigins: readonly EnrolledOrigin[];
  readonly floors: Readonly<Record<string, number>>;
  readonly highestSeen: Readonly<Record<string, number>>;
  readonly cachedEnvelopes: Readonly<Record<string, readonly SignedReleaseEnvelope[]>>;
  readonly mismatchRecords: readonly LocalMismatchRecord[];
  readonly zentriPreference: ZentriReportPreference;
  readonly zentriRateHistory: readonly RateLimitEntry[];
  readonly firstRunDismissed: boolean;
}

function parseUserOrigins(raw: unknown): EnrolledOrigin[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  const out: EnrolledOrigin[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      continue;
    }
    const rec = item as Record<string, unknown>;
    const originRaw = rec["origin"];
    const appRaw = rec["app"];
    const channelRaw = rec["channel"] ?? "stable";
    if (typeof originRaw !== "string" || !isKyAppId(appRaw) || !isReleaseChannel(channelRaw)) {
      continue;
    }
    const normalized = normalizeHttpsOrigin(originRaw);
    if (normalized === null || seen.has(normalized)) {
      continue;
    }
    seen.add(normalized);
    out.push({ origin: normalized, app: appRaw, channel: channelRaw, source: "user" });
  }
  return out;
}

function parseNumberMap(raw: unknown): Record<string, number> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return {};
  }
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) {
      out[k] = v;
    }
  }
  return out;
}

function parsePreference(raw: unknown): ZentriReportPreference {
  if (raw === "ask" || raw === "always" || raw === "never") {
    return raw;
  }
  return "ask";
}

function parseRateHistory(raw: unknown): RateLimitEntry[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  const out: RateLimitEntry[] = [];
  for (const item of raw) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      continue;
    }
    const rec = item as Record<string, unknown>;
    if (
      typeof rec["key"] === "string" &&
      typeof rec["sentAtMs"] === "number" &&
      Number.isFinite(rec["sentAtMs"])
    ) {
      out.push({ key: rec["key"], sentAtMs: rec["sentAtMs"] });
    }
  }
  return out;
}

export async function loadPersistedState(api: WebExtensionApi): Promise<PersistedState> {
  const raw = await api.storage.local.get(Object.values(STORAGE_KEYS));

  const rawCached = raw[STORAGE_KEYS.cachedEnvelopes];
  const cachedEnvelopes: Record<string, SignedReleaseEnvelope[]> = {};
  if (typeof rawCached === "object" && rawCached !== null && !Array.isArray(rawCached)) {
    for (const [k, v] of Object.entries(rawCached as Record<string, unknown>)) {
      if (Array.isArray(v)) {
        // Envelopes are ALWAYS re-verified before use; treat stored cache as untrusted input.
        cachedEnvelopes[k] = v as SignedReleaseEnvelope[];
      }
    }
  }

  const rawRecords = raw[STORAGE_KEYS.mismatchRecords];
  const mismatchRecords = Array.isArray(rawRecords)
    ? (rawRecords.slice(0, MAX_MISMATCH_RECORDS) as LocalMismatchRecord[])
    : [];

  return {
    userOrigins: parseUserOrigins(raw[STORAGE_KEYS.userOrigins]),
    floors: parseNumberMap(raw[STORAGE_KEYS.floors]),
    highestSeen: parseNumberMap(raw[STORAGE_KEYS.highestSeen]),
    cachedEnvelopes,
    mismatchRecords,
    zentriPreference: parsePreference(raw[STORAGE_KEYS.zentriPreference]),
    zentriRateHistory: parseRateHistory(raw[STORAGE_KEYS.zentriRateHistory]),
    firstRunDismissed: raw[STORAGE_KEYS.firstRunDismissed] === true,
  };
}

export async function loadManagedConfig(api: WebExtensionApi): Promise<ManagedConfig> {
  if (api.storage.managed === undefined) {
    return EMPTY_MANAGED_CONFIG;
  }
  try {
    const raw = await api.storage.managed.get(null);
    return parseManagedConfig(raw);
  } catch {
    // Unmanaged Firefox profiles throw when storage.managed has no policy manifest.
    return EMPTY_MANAGED_CONFIG;
  }
}

export async function saveUserOrigins(
  api: WebExtensionApi,
  origins: readonly EnrolledOrigin[],
): Promise<void> {
  await api.storage.local.set({ [STORAGE_KEYS.userOrigins]: origins });
}

export async function saveFloors(
  api: WebExtensionApi,
  floors: Readonly<Record<string, number>>,
  highestSeen: Readonly<Record<string, number>>,
): Promise<void> {
  await api.storage.local.set({
    [STORAGE_KEYS.floors]: floors,
    [STORAGE_KEYS.highestSeen]: highestSeen,
  });
}

export async function saveCachedEnvelopes(
  api: WebExtensionApi,
  cachedEnvelopes: Readonly<Record<string, readonly SignedReleaseEnvelope[]>>,
): Promise<void> {
  await api.storage.local.set({ [STORAGE_KEYS.cachedEnvelopes]: cachedEnvelopes });
}

export async function saveMismatchRecords(
  api: WebExtensionApi,
  records: readonly LocalMismatchRecord[],
): Promise<void> {
  await api.storage.local.set({
    [STORAGE_KEYS.mismatchRecords]: records.slice(0, MAX_MISMATCH_RECORDS),
  });
}

export async function saveZentriPreference(
  api: WebExtensionApi,
  preference: ZentriReportPreference,
): Promise<void> {
  await api.storage.local.set({ [STORAGE_KEYS.zentriPreference]: preference });
}

export async function saveZentriRateHistory(
  api: WebExtensionApi,
  history: readonly RateLimitEntry[],
): Promise<void> {
  await api.storage.local.set({ [STORAGE_KEYS.zentriRateHistory]: history });
}

export async function saveFirstRunDismissed(
  api: WebExtensionApi,
  dismissed: boolean,
): Promise<void> {
  await api.storage.local.set({ [STORAGE_KEYS.firstRunDismissed]: dismissed });
}

/**
 * Mismatch report delivery (background context only, NEVER through the page):
 * 1. Enterprise managed report_endpoint (HTTPS only, automatic when configured).
 * 2. Opt-in Krotri security report to https://reports.krotri.app (HPKE-sealed to
 *    pinned primary/backup public key, minimal §3 payload, rate-limited, reads
 *    only HTTP status code, zero signal back to the page).
 */

import type { ReportEndpointPins } from "../config/pins.js";
import { utf8ToBytes } from "../core/bytes.js";
import type { SupportedBrowserKind } from "../core/copy.js";
import { sealZentriReport } from "../core/hpke.js";
import { validateHttpsReportEndpoint, type ManagedConfig } from "../core/managed-config.js";
import {
  buildZentriReportPayload,
  checkZentriRateLimit,
  isEligibleForZentriReport,
  recordZentriReportSent,
  type LocalMismatchRecord,
  type RateLimitEntry,
  type ZentriReportPayload,
} from "../core/report.js";
import type { FetchLike } from "./manifest-fetcher.js";

const REPORT_TIMEOUT_MS = 10_000;

export async function sendEnterpriseReport(params: {
  readonly record: LocalMismatchRecord;
  readonly managedConfig: ManagedConfig;
  readonly fetchFn?: FetchLike;
}): Promise<boolean> {
  const endpointRaw = params.managedConfig.report_endpoint;
  if (endpointRaw === null) {
    return false;
  }
  const endpoint = validateHttpsReportEndpoint(endpointRaw);
  if (endpoint === null) {
    return false;
  }
  const fetchFn = params.fetchFn ?? globalThis.fetch.bind(globalThis);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REPORT_TIMEOUT_MS);
  try {
    const resp = await fetchFn(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(params.record),
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      referrerPolicy: "no-referrer",
      signal: controller.signal,
    });
    return resp.status >= 200 && resp.status < 300;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

export type SendZentriReportOutcome =
  | {
      readonly status: "sent";
      readonly updatedHistory: readonly RateLimitEntry[];
      readonly payload: ZentriReportPayload;
    }
  | {
      readonly status: "rate-limited";
      readonly reason: "per-origin-release" | "daily-total";
      readonly updatedHistory: readonly RateLimitEntry[];
    }
  | {
      readonly status: "blocked";
      readonly reason: string;
    }
  | {
      readonly status: "failed";
      readonly reason: string;
    };

export async function sendOptInZentriReport(params: {
  readonly record: LocalMismatchRecord;
  readonly managedConfig: ManagedConfig;
  readonly highestSeenSequence: number | null;
  readonly rateHistory: readonly RateLimitEntry[];
  readonly pins: ReportEndpointPins;
  readonly kyverifyVersion: string;
  readonly browserName: SupportedBrowserKind;
  readonly browserVersion: string;
  readonly nowMs?: number;
  readonly spkiPinBroken?: boolean;
  readonly fetchFn?: FetchLike;
}): Promise<SendZentriReportOutcome> {
  const nowMs = params.nowMs ?? Date.now();

  if (params.spkiPinBroken === true) {
    return { status: "blocked", reason: "spki-pin-mismatch" };
  }

  const eligibility = isEligibleForZentriReport({
    record: params.record,
    managedConfig: params.managedConfig,
    highestSeenSequence: params.highestSeenSequence,
  });
  if (!eligibility.eligible) {
    return { status: "blocked", reason: eligibility.reason };
  }

  const rateCheck = checkZentriRateLimit({
    history: params.rateHistory,
    origin: params.record.origin,
    app: params.record.app,
    channel: params.record.channel,
    sequence: eligibility.sequence,
    nowMs,
  });
  if (!rateCheck.allowed) {
    return {
      status: "rate-limited",
      reason: rateCheck.reason,
      updatedHistory: rateCheck.pruned,
    };
  }

  const activeKey = params.pins.primaryKey ?? params.pins.backupKey;
  if (activeKey === null) {
    return { status: "blocked", reason: "report-public-key-unprovisioned" };
  }

  const endpoint = validateHttpsReportEndpoint(params.pins.endpointUrl);
  if (endpoint === null) {
    return { status: "blocked", reason: "invalid-report-endpoint" };
  }

  const payload = buildZentriReportPayload({
    record: params.record,
    sequence: eligibility.sequence,
    kyverifyVersion: params.kyverifyVersion,
    browserName: params.browserName,
    browserVersion: params.browserVersion,
  });
  if (payload === null) {
    return { status: "blocked", reason: "payload-invalid-or-oversized" };
  }

  const sealed = await sealZentriReport({
    keyId: activeKey.keyId,
    recipientPublicKeyBase64: activeKey.publicKeyBase64,
    payloadJsonBytes: utf8ToBytes(JSON.stringify(payload)),
  });

  const fetchFn = params.fetchFn ?? globalThis.fetch.bind(globalThis);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REPORT_TIMEOUT_MS);
  try {
    const resp = await fetchFn(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(sealed),
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      referrerPolicy: "no-referrer",
      signal: controller.signal,
    });
    // Spec §9: KyVerify reads ONLY the HTTP status code (202); response body is ignored.
    if (resp.status === 202 || (resp.status >= 200 && resp.status < 300)) {
      const updatedHistory = recordZentriReportSent({
        history: rateCheck.pruned,
        origin: params.record.origin,
        app: params.record.app,
        channel: params.record.channel,
        sequence: eligibility.sequence,
        nowMs,
      });
      return { status: "sent", updatedHistory, payload };
    }
    return { status: "failed", reason: `http-${resp.status}` };
  } catch (err) {
    return {
      status: "failed",
      reason: err instanceof Error ? err.message : "network-error",
    };
  } finally {
    clearTimeout(timer);
  }
}

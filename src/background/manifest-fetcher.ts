/**
 * Release manifest fetcher (spec §1).
 *
 * Transport is NEVER trusted: every fetched JSON envelope is verified through
 * verifyReleaseEnvelope (schema + CSP + hybridsig + Sigsum + app/channel + floor).
 *
 * Sources checked per enrolled origin:
 * 1. Separate release feed: <feedBaseUrl>/<app>/<channel>.json
 * 2. App server well-known: <origin>/.well-known/kyverify/<app>.json (for
 *    air-gapped / no-egress Enterprise installs)
 *
 * A feed or well-known response may contain either a single signed envelope
 * object or an array of signed envelopes (e.g., current + previous accepted
 * releases during a rollout window).
 */

import type { EnrolledOrigin } from "../config/origins.js";
import { RELEASE_FEED_BASE_URL } from "../config/pins.js";
import { bytesToUtf8, concatBytes } from "../core/bytes.js";
import {
  floorKey,
  verifyReleaseEnvelope,
  type SignedReleaseEnvelope,
  type TrustAnchors,
  type VerifiedRelease,
  type VerifyEnvelopeResult,
} from "../core/manifest.js";

export const MAX_ENVELOPE_RESPONSE_BYTES = 512 * 1024; // 512 KiB
const FETCH_TIMEOUT_MS = 10_000;

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface FetchManifestsResult {
  readonly accepted: readonly VerifiedRelease[];
  readonly acceptedEnvelopes: readonly SignedReleaseEnvelope[];
  readonly updatedFloor: number;
  readonly highestSeenSequence: number;
  readonly failures: readonly Extract<VerifyEnvelopeResult, { readonly ok: false }>[];
  readonly sourcesAttempted: number;
  readonly sourcesReachable: number;
}

/**
 * Stream a Response body with a hard byte limit, cancelling the stream
 * immediately if cumulative bytes exceed maxBytes (prevents memory exhaustion
 * from a hostile well-known server before signature verification).
 */
async function readBoundedResponseText(
  resp: Response,
  maxBytes: number,
): Promise<{ readonly ok: true; readonly text: string } | { readonly ok: false; readonly reason: string }> {
  const clHeader = resp.headers.get("content-length");
  if (clHeader !== null && /^\d+$/.test(clHeader.trim())) {
    const declared = Number.parseInt(clHeader.trim(), 10);
    if (declared > maxBytes) {
      if (resp.body !== null) {
        try {
          await resp.body.cancel();
        } catch {
          // Ignore cancel errors on already-closed streams.
        }
      }
      return { ok: false, reason: "manifest-response-too-large" };
    }
  }

  if (resp.body === null) {
    const buf = new Uint8Array(await resp.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      return { ok: false, reason: "manifest-response-too-large" };
    }
    try {
      return { ok: true, text: bytesToUtf8(buf) };
    } catch {
      return { ok: false, reason: "manifest-invalid-utf8" };
    }
  }

  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value !== undefined) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel();
          return { ok: false, reason: "manifest-response-too-large" };
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  const combined = concatBytes(...chunks);
  try {
    return { ok: true, text: bytesToUtf8(combined) };
  } catch {
    return { ok: false, reason: "manifest-invalid-utf8" };
  }
}

async function fetchJsonStrict(
  url: string,
  fetchFn: FetchLike,
): Promise<{ readonly ok: true; readonly data: unknown } | { readonly ok: false; readonly reason: string }> {
  if (!url.startsWith("https://")) {
    return { ok: false, reason: "non-https-manifest-url" };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const resp = await fetchFn(url, {
      method: "GET",
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      referrerPolicy: "no-referrer",
      signal: controller.signal,
    });
    if (!resp.ok) {
      return { ok: false, reason: `http-${resp.status}` };
    }
    const bodyRes = await readBoundedResponseText(resp, MAX_ENVELOPE_RESPONSE_BYTES);
    if (!bodyRes.ok) {
      return bodyRes;
    }
    const parsed: unknown = JSON.parse(bodyRes.text);
    return { ok: true, data: parsed };
  } catch (err) {
    const msg = err instanceof Error ? err.message : "fetch-failed";
    return { ok: false, reason: msg };
  } finally {
    clearTimeout(timer);
  }
}

function unwrapEnvelopeCandidates(data: unknown): readonly unknown[] {
  if (Array.isArray(data)) {
    return data.slice(0, 16);
  }
  return [data];
}

export async function fetchAndVerifyReleasesForOrigin(params: {
  readonly enrolled: EnrolledOrigin;
  readonly trustAnchors: TrustAnchors;
  readonly currentFloor: number;
  readonly currentHighestSeen: number;
  readonly cachedEnvelopes: readonly SignedReleaseEnvelope[];
  readonly feedBaseUrl?: string;
  readonly fetchFn?: FetchLike;
}): Promise<FetchManifestsResult> {
  const {
    enrolled,
    trustAnchors,
    currentFloor,
    currentHighestSeen,
    cachedEnvelopes,
    feedBaseUrl = RELEASE_FEED_BASE_URL,
    fetchFn = globalThis.fetch.bind(globalThis),
  } = params;

  const feedUrl = `${feedBaseUrl}/${enrolled.app}/${enrolled.channel}.json`;
  const wellKnownUrl = `${enrolled.origin}/.well-known/kyverify/${enrolled.app}.json`;

  const candidates: unknown[] = [...cachedEnvelopes];
  let sourcesAttempted = 0;
  let sourcesReachable = 0;

  for (const url of [feedUrl, wellKnownUrl]) {
    sourcesAttempted += 1;
    const res = await fetchJsonStrict(url, fetchFn);
    if (res.ok) {
      sourcesReachable += 1;
      candidates.push(...unwrapEnvelopeCandidates(res.data));
    }
  }

  // First pass: verify all candidates against current floor to discover the highest
  // authentic min_sequence floor across ALL sources (prevents hiding newer min_sequence).
  const key = floorKey(enrolled.app, enrolled.channel);
  const builtinFloor = trustAnchors.builtinFloors[key] ?? 0;
  let discoveredFloor = Math.max(builtinFloor, currentFloor);
  let highestSeen = currentHighestSeen;

  const firstPassVerified: { readonly verified: VerifiedRelease; readonly raw: SignedReleaseEnvelope }[] = [];
  const failures: Extract<VerifyEnvelopeResult, { readonly ok: false }>[] = [];

  for (const raw of candidates) {
    const res = await verifyReleaseEnvelope({
      rawEnvelope: raw,
      expectedApp: enrolled.app,
      expectedChannel: enrolled.channel,
      trustAnchors,
      storedFloor: discoveredFloor,
    });
    if (res.ok) {
      if (res.verified.newFloor > discoveredFloor) {
        discoveredFloor = res.verified.newFloor;
      }
      if (res.verified.manifest.sequence > highestSeen) {
        highestSeen = res.verified.manifest.sequence;
      }
      firstPassVerified.push({
        verified: res.verified,
        raw: raw as SignedReleaseEnvelope,
      });
    } else {
      if (res.observedFloor !== undefined && res.observedFloor > discoveredFloor) {
        discoveredFloor = res.observedFloor;
      }
      if (res.sequence !== undefined && res.sequence > highestSeen) {
        highestSeen = res.sequence;
      }
      failures.push(res);
    }
  }

  // Second pass: re-filter accepted releases against the final monotonic floor
  // so a release valid before seeing the feed's higher min_sequence is dropped.
  const bySequence = new Map<number, { readonly verified: VerifiedRelease; readonly raw: SignedReleaseEnvelope }>();
  for (const item of firstPassVerified) {
    if (item.verified.manifest.sequence < discoveredFloor) {
      failures.push({
        ok: false,
        kind: "rollback-below-floor",
        reason: `sequence ${item.verified.manifest.sequence} is below updated rollback floor ${discoveredFloor}`,
        observedFloor: discoveredFloor,
        sequence: item.verified.manifest.sequence,
        effectiveFloor: discoveredFloor,
      });
      continue;
    }
    bySequence.set(item.verified.manifest.sequence, item);
  }

  // Sort newest sequence first.
  const sorted = [...bySequence.values()].sort(
    (a, b) => b.verified.manifest.sequence - a.verified.manifest.sequence,
  );

  return {
    accepted: sorted.map((s) => s.verified),
    acceptedEnvelopes: sorted.map((s) => s.raw),
    updatedFloor: discoveredFloor,
    highestSeenSequence: highestSeen,
    failures,
    sourcesAttempted,
    sourcesReachable,
  };
}

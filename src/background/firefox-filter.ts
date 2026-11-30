/**
 * Desktop Firefox response verification (spec §3):
 * - Blocking webRequest.onHeadersReceived replaces Content-Security-Policy and
 *   sets Integrity-Policy on enrolled origins.
 * - webRequest.filterResponseData hashes every document, script, style, font,
 *   and wasm response BEFORE the page gets any bytes, replacing mismatches with
 *   a safe stub and marking the tab red.
 * - Gates both listeners on enrollment/init readiness so enrolled requests
 *   arriving during startup can NEVER bypass verification (fail closed).
 * - SPKI pin verification on Firefox for reports.zentri.me via getSecurityInfo.
 */

import {
  extractHttpsOrigin,
  MAX_VERIFIED_URL_LENGTH,
  type EnrolledOrigin,
} from "../config/origins.js";
import {
  buildEnforcedCsp,
  INTEGRITY_POLICY_HEADER_NAME,
  INTEGRITY_POLICY_HEADER_VALUE,
  LOCKDOWN_CSP,
} from "../core/csp.js";
import {
  classifyResourceType,
  MAX_FILTERED_RESPONSE_BYTES,
  stubForResourceType,
  verifyFirefoxResponseBody,
} from "../core/firefox-verifier.js";
import type { VerifiedRelease } from "../core/manifest.js";
import type { MismatchKind } from "../core/report.js";
import type { HttpHeader, WebExtensionApi, WebRequestDetails } from "../env/webextension.d.ts";

export interface FirefoxMismatchCallbackParams {
  readonly tabId: number;
  readonly documentId: string;
  readonly origin: string;
  readonly kind: MismatchKind;
  readonly path: string;
  readonly expectedHash?: string;
  readonly observedHash?: string;
  readonly reason: string;
}

export interface FirefoxVerifiedDocCallbackParams {
  readonly tabId: number;
  readonly documentId: string;
  readonly origin: string;
  readonly matchedRelease: VerifiedRelease;
}

export interface FirefoxMainFrameStartParams {
  readonly tabId: number;
  readonly documentId: string;
  readonly origin: string;
}

export function replaceSecurityHeaders(
  headers: readonly HttpHeader[] | undefined,
  enforcedCsp: string,
): HttpHeader[] {
  const filtered: HttpHeader[] = [];
  for (const h of headers ?? []) {
    const lower = h.name.toLowerCase();
    if (lower === "content-security-policy" || lower === "integrity-policy") {
      continue;
    }
    filtered.push(h);
  }
  filtered.push({ name: "Content-Security-Policy", value: enforcedCsp });
  filtered.push({ name: INTEGRITY_POLICY_HEADER_NAME, value: INTEGRITY_POLICY_HEADER_VALUE });
  return filtered;
}

export function installFirefoxVerifiers(params: {
  readonly api: WebExtensionApi;
  readonly isEnrollmentReady: () => boolean;
  readonly waitForEnrollment: () => Promise<void>;
  readonly getEnrolledOrigin: (origin: string) => EnrolledOrigin | undefined;
  readonly getVerifiedReleases: (origin: string) => readonly VerifiedRelease[];
  readonly getActiveDocumentId: (tabId: number) => string;
  readonly onMainFrameRequestStart: (info: FirefoxMainFrameStartParams) => void;
  readonly onMismatch: (info: FirefoxMismatchCallbackParams) => void;
  readonly onMainFrameVerified: (info: FirefoxVerifiedDocCallbackParams) => void;
  readonly reportEndpointUrl: string;
  readonly reportSpkiPins: readonly string[];
  readonly onReportSpkiMismatch: () => void;
}): boolean {
  const wr = params.api.webRequest;
  if (wr === undefined || typeof wr.filterResponseData !== "function") {
    return false;
  }
  const filterResponseData = wr.filterResponseData.bind(wr);

  const computeHeaderDecision = (
    details: WebRequestDetails,
    origin: string,
  ): { readonly responseHeaders?: HttpHeader[] } | undefined => {
    if (params.getEnrolledOrigin(origin) === undefined) {
      return undefined;
    }
    const verified = params.getVerifiedReleases(origin);
    const csp =
      details.url.length > MAX_VERIFIED_URL_LENGTH || verified.length === 0
        ? LOCKDOWN_CSP
        : buildEnforcedCsp(
            verified.map((v) => ({
              normalizedCsp: v.normalizedCsp,
              scriptHashes: v.scriptHashes,
            })),
          );
    return {
      responseHeaders: replaceSecurityHeaders(details.responseHeaders, csp),
    };
  };

  // 1. Blocking header replacement for documents & frames on enrolled origins,
  //    plus SPKI pin verification on Firefox for reports.zentri.me.
  wr.onHeadersReceived.addListener(
    (details: WebRequestDetails) => {
      if (
        details.url === params.reportEndpointUrl &&
        params.reportSpkiPins.length > 0 &&
        typeof wr.getSecurityInfo === "function"
      ) {
        void wr.getSecurityInfo(details.requestId).then((secInfo) => {
          const leaf = secInfo.certificates?.[0];
          const spki = leaf?.subjectPublicKeyInfoDigest?.sha256;
          if (spki === undefined || !params.reportSpkiPins.includes(spki)) {
            params.onReportSpkiMismatch();
          }
        });
        return;
      }

      if (details.type !== "main_frame" && details.type !== "sub_frame") {
        return;
      }
      const origin = extractHttpsOrigin(details.url);
      if (origin === null) {
        return;
      }

      if (params.isEnrollmentReady()) {
        return computeHeaderDecision(details, origin);
      }

      // Enrollment/storage is still loading: defer response headers until ready
      // (Firefox blocking webRequest natively awaits returned Promises).
      // If initialization fails, fail closed with LOCKDOWN_CSP.
      return params
        .waitForEnrollment()
        .then(() => computeHeaderDecision(details, origin))
        .catch(() => ({
          responseHeaders: replaceSecurityHeaders(details.responseHeaders, LOCKDOWN_CSP),
        }));
    },
    { urls: ["https://*/*"] },
    ["blocking", "responseHeaders"],
  );

  // 2. Response body hashing BEFORE the page gets any bytes.
  wr.onBeforeRequest.addListener(
    (details: WebRequestDetails) => {
      const origin = extractHttpsOrigin(details.url);
      if (origin === null) {
        return;
      }
      const resourceType = classifyResourceType(details.type, details.url);
      if (resourceType === null) {
        return;
      }

      const readyAtStart = params.isEnrollmentReady();
      // If enrollment is already loaded and this origin is not enrolled, do not filter.
      if (readyAtStart && params.getEnrolledOrigin(origin) === undefined) {
        return;
      }

      const boundDocId =
        resourceType === "main_frame"
          ? details.documentId ?? `ff-${details.tabId}-${details.requestId}`
          : null;
      if (boundDocId !== null && readyAtStart) {
        params.onMainFrameRequestStart({
          tabId: details.tabId,
          documentId: boundDocId,
          origin,
        });
      }

      // Must call filterResponseData synchronously inside onBeforeRequest so
      // bytes are buffered even if enrollment is still loading asynchronously.
      const filter = filterResponseData(details.requestId);
      const chunks: Uint8Array[] = [];
      let totalLength = 0;
      let overflow = false;
      let bypassedUnenrolled = false;
      let stopped = false;

      if (!readyAtStart) {
        // As soon as enrollment resolves, immediately release non-enrolled
        // streams via filter.disconnect() so large responses are never truncated.
        void params.waitForEnrollment().then(
          () => {
            if (stopped) {
              return;
            }
            if (params.getEnrolledOrigin(origin) === undefined) {
              bypassedUnenrolled = true;
              for (const c of chunks) {
                filter.write(c);
              }
              chunks.length = 0;
              filter.disconnect();
            }
          },
          () => {
            // Initialization error is handled fail-closed in filter.onstop.
          },
        );
      }

      filter.ondata = (event) => {
        if (bypassedUnenrolled) {
          return;
        }
        const chunk = new Uint8Array(event.data);
        totalLength += chunk.byteLength;
        if (totalLength > MAX_FILTERED_RESPONSE_BYTES) {
          overflow = true;
          return;
        }
        chunks.push(chunk);
      };

      filter.onstop = () => {
        stopped = true;
        if (bypassedUnenrolled) {
          return;
        }
        void (async () => {
          let enrollmentLoadFailed = false;
          if (!params.isEnrollmentReady()) {
            try {
              await params.waitForEnrollment();
            } catch {
              enrollmentLoadFailed = true;
            }
          }

          // If initialization failed while a response was buffered, fail closed!
          if (enrollmentLoadFailed) {
            filter.write(stubForResourceType(resourceType));
            filter.close();
            return;
          }

          // If enrollment is now ready and this origin is NOT enrolled, pass bytes through untouched.
          if (params.getEnrolledOrigin(origin) === undefined) {
            if (!overflow) {
              for (const c of chunks) {
                filter.write(c);
              }
              filter.close();
            } else {
              // Avoid writing a silently truncated body if overflow happened before init settled.
              filter.disconnect();
            }
            return;
          }

          if (boundDocId !== null && !readyAtStart) {
            params.onMainFrameRequestStart({
              tabId: details.tabId,
              documentId: boundDocId,
              origin,
            });
          }

          const docId =
            boundDocId ?? details.documentId ?? params.getActiveDocumentId(details.tabId);
          if (details.url.length > MAX_VERIFIED_URL_LENGTH) {
            filter.write(stubForResourceType(resourceType));
            filter.close();
            params.onMismatch({
              tabId: details.tabId,
              documentId: docId,
              origin,
              kind: "unlisted-path",
              path: details.url,
              reason: "request-url-exceeds-size-cap",
            });
            return;
          }
          if (overflow) {
            filter.write(stubForResourceType(resourceType));
            filter.close();
            params.onMismatch({
              tabId: details.tabId,
              documentId: docId,
              origin,
              kind: "hash-mismatch",
              path: details.url,
              reason: "response-exceeds-size-cap",
            });
            return;
          }

          const combined = new Uint8Array(totalLength);
          let offset = 0;
          for (const c of chunks) {
            combined.set(c, offset);
            offset += c.byteLength;
          }

          const verifiedReleases = params.getVerifiedReleases(origin);
          const decision = await verifyFirefoxResponseBody({
            resourceType,
            rawUrl: details.url,
            bodyBytes: combined,
            acceptedManifests: verifiedReleases.map((v) => v.manifest),
          });

          if (decision.allow) {
            // Recheck rollback eligibility against the LIVE accepted release set
            // after async SHA-384 hashing in case the shared floor advanced mid-hash.
            const currentReleases = params.getVerifiedReleases(origin);
            const stillAccepted = currentReleases.find(
              (v) =>
                v.manifest.app === decision.matchedManifest.app &&
                v.manifest.channel === decision.matchedManifest.channel &&
                v.manifest.sequence === decision.matchedManifest.sequence,
            );
            if (stillAccepted === undefined) {
              filter.write(stubForResourceType(resourceType));
              filter.close();
              params.onMismatch({
                tabId: details.tabId,
                documentId: docId,
                origin,
                kind: "rollback-below-floor",
                path: decision.path,
                observedHash: decision.observedHash,
                reason: "release retired by rollback floor during response verification",
              });
              return;
            }
            filter.write(combined);
            filter.close();
            if (resourceType === "main_frame") {
              params.onMainFrameVerified({
                tabId: details.tabId,
                documentId: docId,
                origin,
                matchedRelease: stillAccepted,
              });
            }
          } else {
            filter.write(decision.stubBytes);
            filter.close();
            const payload: {
              tabId: number;
              documentId: string;
              origin: string;
              kind: MismatchKind;
              path: string;
              expectedHash?: string;
              observedHash?: string;
              reason: string;
            } = {
              tabId: details.tabId,
              documentId: docId,
              origin,
              kind: decision.kind,
              path: decision.path,
              reason: decision.reason,
            };
            if (decision.expectedHash !== undefined) {
              payload.expectedHash = decision.expectedHash;
            }
            if (decision.observedHash !== undefined) {
              payload.observedHash = decision.observedHash;
            }
            params.onMismatch(payload);
          }
        })();
      };

      filter.onerror = () => {
        filter.disconnect();
      };
    },
    { urls: ["https://*/*"] },
    ["blocking"],
  );

  return true;
}

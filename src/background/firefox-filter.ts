/**
 * Desktop Firefox response verification (spec §3):
 * - Blocking webRequest.onHeadersReceived replaces Content-Security-Policy and
 *   sets Integrity-Policy on enrolled origins.
 * - Blocking webRequest.onBeforeRequest awaits fast local enrollment loading
 *   before the request starts so non-enrolled origins NEVER have a StreamFilter
 *   attached (zero buffering, zero truncation), while enrolled origins always
 *   receive full webRequest.filterResponseData SHA-384 body hashing before the
 *   page receives any bytes.
 * - Fails closed on initialization errors and oversized URLs.
 * - SPKI pin verification on Firefox for reports.krotri.app via getSecurityInfo.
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
  type CheckedResourceType,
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
  readonly url: string;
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
  /** True once local storage & managed config enrollment map is loaded. */
  readonly isEnrollmentReady: () => boolean;
  /** Awaits fast local storage + managed config enrollment loading (no network). */
  readonly waitForEnrollment: () => Promise<void>;
  /** True once full initialization (enrollment + initial manifest verification) finished. */
  readonly isInitReady: () => boolean;
  /** Awaits full initialization (enrollment + initial manifest verification). */
  readonly waitForInit: () => Promise<void>;
  /** Optional: true when a manifest refresh for this origin is currently in flight. */
  readonly hasPendingRefresh?: (origin: string) => boolean;
  /** Optional: awaits an in-flight manifest refresh for this origin before emitting CSP headers. */
  readonly waitForPendingRefresh?: (origin: string) => Promise<void>;
  readonly getEnrolledOrigin: (origin: string) => EnrolledOrigin | undefined;
  readonly getVerifiedReleases: (origin: string) => readonly VerifiedRelease[];
  readonly getActiveDocumentId: (tabId: number) => string;
  readonly onMainFrameRequestStart: (info: FirefoxMainFrameStartParams) => void;
  readonly onMainFrameRequestError?: (info: FirefoxMainFrameStartParams) => void;
  readonly onMismatch: (info: FirefoxMismatchCallbackParams) => void;
  readonly onMainFrameVerified: (info: FirefoxVerifiedDocCallbackParams) => void;
  readonly onSubresourceVerified?: (info: FirefoxVerifiedDocCallbackParams) => void;
  readonly reportEndpointUrl: string;
  readonly reportSpkiPins: readonly string[];
  readonly onReportSpkiMismatch: () => void;
}): boolean {
  const wr = params.api.webRequest;
  if (wr === undefined || typeof wr.filterResponseData !== "function") {
    return false;
  }
  const filterResponseData = wr.filterResponseData.bind(wr);
  // Tracks enrolled requests with an active StreamFilter and snapshots the exact
  // release set written into their CSP response header so body verification can
  // never accept a release whose hashes were absent from that response's CSP.
  const activeFilterRequestIds = new Set<string>();
  const headerReleasesByRequestId = new Map<string, readonly VerifiedRelease[]>();

  const computeHeaderDecision = (
    details: WebRequestDetails,
    origin: string,
  ): { readonly responseHeaders?: HttpHeader[] } | undefined => {
    if (params.getEnrolledOrigin(origin) === undefined) {
      return undefined;
    }
    const verified = [...params.getVerifiedReleases(origin)];
    const oversized = details.url.length > MAX_VERIFIED_URL_LENGTH;
    const effectiveReleases = oversized ? [] : verified;
    if (activeFilterRequestIds.has(details.requestId)) {
      headerReleasesByRequestId.set(details.requestId, effectiveReleases);
    }
    const csp =
      effectiveReleases.length === 0
        ? LOCKDOWN_CSP
        : buildEnforcedCsp(
            effectiveReleases.map((v) => ({
              normalizedCsp: v.normalizedCsp,
              scriptHashes: v.scriptHashes,
            })),
          );
    return {
      responseHeaders: replaceSecurityHeaders(details.responseHeaders, csp),
    };
  };

  const attachEnrolledBodyFilter = (
    details: WebRequestDetails,
    origin: string,
    resourceType: CheckedResourceType,
  ): void => {
    const isMainFrame = resourceType === "main_frame";
    // A subresource belongs to the tab's active document, whose verdict is keyed by its
    // main-frame request. The documentId newer Firefox versions put on a subresource
    // request names the loaded document instead and matches no verdict.
    const boundDocId = isMainFrame
      ? details.documentId ?? `ff-${details.tabId}-${details.requestId}`
      : params.getActiveDocumentId(details.tabId);
    if (isMainFrame) {
      params.onMainFrameRequestStart({
        tabId: details.tabId,
        documentId: boundDocId,
        origin,
        url: details.url,
      });
    }

    const filter = filterResponseData(details.requestId);
    activeFilterRequestIds.add(details.requestId);
    const chunks: Uint8Array[] = [];
    let totalLength = 0;
    let overflow = false;

    filter.ondata = (event) => {
      const chunk = new Uint8Array(event.data);
      totalLength += chunk.byteLength;
      if (totalLength > MAX_FILTERED_RESPONSE_BYTES) {
        overflow = true;
        return;
      }
      chunks.push(chunk);
    };

    filter.onstop = () => {
      void (async () => {
        activeFilterRequestIds.delete(details.requestId);
        const headerSnapshot = headerReleasesByRequestId.get(details.requestId);
        headerReleasesByRequestId.delete(details.requestId);

        let filterClosed = false;
        const closeWithBytes = (bytes: Uint8Array): void => {
          if (filterClosed) {
            return;
          }
          filterClosed = true;
          filter.write(bytes);
          filter.close();
        };

        try {
          if (!params.isInitReady()) {
            try {
              await params.waitForInit();
            } catch {
              closeWithBytes(stubForResourceType(resourceType));
              if (isMainFrame) {
                params.onMainFrameRequestError?.({
                  tabId: details.tabId,
                  documentId: boundDocId,
                  origin,
                  url: details.url,
                });
              }
              return;
            }
          }

          const docId = boundDocId;
          if (details.url.length > MAX_VERIFIED_URL_LENGTH) {
            closeWithBytes(stubForResourceType(resourceType));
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
            closeWithBytes(stubForResourceType(resourceType));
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

          // If onHeadersReceived already emitted a CSP header for this request,
          // verify the response body strictly against the release set encoded in
          // that header so a newly refreshed release is never released under an
          // incompatible older CSP.
          const candidateReleases =
            headerSnapshot !== undefined ? headerSnapshot : params.getVerifiedReleases(origin);
          const decision = await verifyFirefoxResponseBody({
            resourceType,
            rawUrl: details.url,
            bodyBytes: combined,
            acceptedManifests: candidateReleases.map((v) => v.manifest),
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
              closeWithBytes(stubForResourceType(resourceType));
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
            closeWithBytes(combined);
            if (resourceType === "main_frame") {
              params.onMainFrameVerified({
                tabId: details.tabId,
                documentId: docId,
                origin,
                matchedRelease: stillAccepted,
              });
            } else {
              params.onSubresourceVerified?.({
                tabId: details.tabId,
                documentId: docId,
                origin,
                matchedRelease: stillAccepted,
              });
            }
          } else {
            closeWithBytes(decision.stubBytes);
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
        } catch {
          try {
            closeWithBytes(stubForResourceType(resourceType));
          } catch {
            // Filter may already be closed or disconnected.
          }
          params.onMismatch({
            tabId: details.tabId,
            documentId: boundDocId,
            origin,
            kind: "hash-mismatch",
            path: details.url,
            reason: "response-verification-error",
          });
        }
      })();
    };

    filter.onerror = () => {
      activeFilterRequestIds.delete(details.requestId);
      headerReleasesByRequestId.delete(details.requestId);
      if (isMainFrame) {
        params.onMainFrameRequestError?.({
          tabId: details.tabId,
          documentId: boundDocId,
          origin,
          url: details.url,
        });
      }
      filter.disconnect();
    };
  };

  // 1. Blocking header replacement for documents & frames on enrolled origins,
  //    plus SPKI pin verification on Firefox for reports.krotri.app.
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

      const resolveHeadersAfterRefresh = ():
        | { readonly responseHeaders?: HttpHeader[] }
        | undefined
        | Promise<{ readonly responseHeaders?: HttpHeader[] } | undefined> => {
        if (
          params.waitForPendingRefresh !== undefined &&
          params.hasPendingRefresh?.(origin) === true
        ) {
          return params
            .waitForPendingRefresh(origin)
            .catch(() => {})
            .then(() => computeHeaderDecision(details, origin));
        }
        return computeHeaderDecision(details, origin);
      };

      if (params.isEnrollmentReady()) {
        if (params.getEnrolledOrigin(origin) === undefined) {
          return;
        }
        if (params.isInitReady()) {
          return resolveHeadersAfterRefresh();
        }
        return params
          .waitForInit()
          .then(() => resolveHeadersAfterRefresh())
          .catch(() => ({
            responseHeaders: replaceSecurityHeaders(details.responseHeaders, LOCKDOWN_CSP),
          }));
      }

      // Await fast local enrollment first; non-enrolled origins return immediately
      // without waiting for manifest network fetches.
      return params
        .waitForEnrollment()
        .then(() => {
          if (params.getEnrolledOrigin(origin) === undefined) {
            return undefined;
          }
          return params.waitForInit().then(() => resolveHeadersAfterRefresh());
        })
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

      if (params.isEnrollmentReady()) {
        if (params.getEnrolledOrigin(origin) === undefined) {
          return;
        }
        attachEnrolledBodyFilter(details, origin, resourceType);
        return;
      }

      // Defer starting the request until local enrollment loads (~1ms) so
      // non-enrolled origins NEVER have a StreamFilter attached (lossless) and
      // enrolled origins always attach their filter before any response arrives.
      return params
        .waitForEnrollment()
        .then(() => {
          if (params.getEnrolledOrigin(origin) !== undefined) {
            attachEnrolledBodyFilter(details, origin, resourceType);
          }
          return undefined;
        })
        .catch(() => ({ cancel: true }));
    },
    { urls: ["https://*/*"] },
    ["blocking"],
  );

  return true;
}

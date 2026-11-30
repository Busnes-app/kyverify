/**
 * Isolated-world document_start content script injected ONLY on enrolled origins
 * in the top frame (allFrames: false) (spec §3, §4, §6).
 *
 * Responsibilities:
 * 1. Detect any active service worker controller at document_start -> mismatch.
 * 2. Forward any securitypolicyviolation events (path-sanitized) -> mismatch.
 * 3. Re-check verification state on bfcache restore (pageshow.persisted).
 * 4. Perform the one-time kyverify:hello -> MessageChannel handshake ONLY when
 *    background confirms this exact document is verified.
 */

import { getExtensionApi } from "../background/api.js";
import { sanitizeResourcePath } from "../core/report.js";
import type { ExtensionPort } from "../env/webextension.d.ts";
import {
  NOTICE_PROTOCOL_VERSION,
  parsePagePortRequest,
  validatePageWindowMessageEvent,
  type ExtensionPortResponse,
  type ExtensionReadyMessage,
  type VerifiedPageStatus,
} from "../protocol/notice-contract.js";

const PAGE_PORT_NAME = "kyverify-page-bridge";

function initBridge(): void {
  // Top frame only (defense-in-depth alongside allFrames: false).
  if (window !== window.top) {
    return;
  }

  const api = getExtensionApi();

  let documentViolated = false;
  let activeBgPort: ExtensionPort | null = null;
  let activePagePort: MessagePort | null = null;
  let verifiedDocumentId: string | null = null;

  const closeBridgePorts = (): void => {
    if (activeBgPort !== null) {
      activeBgPort.disconnect();
      activeBgPort = null;
    }
    if (activePagePort !== null) {
      activePagePort.close();
      activePagePort = null;
    }
  };

  // 1. Service worker check at document_start (spec §3).
  if ("serviceWorker" in navigator && navigator.serviceWorker.controller !== null) {
    documentViolated = true;
    void api.runtime.sendMessage({
      type: "kyverify:cs:sw-detected",
      scriptUrl: sanitizeResourcePath(navigator.serviceWorker.controller.scriptURL),
    });
  }

  // 2. CSP violation listener (spec §3).
  document.addEventListener("securitypolicyviolation", (event) => {
    documentViolated = true;
    closeBridgePorts();
    void api.runtime.sendMessage({
      type: "kyverify:cs:csp-violation",
      directive: event.effectiveDirective || event.violatedDirective,
      blockedUri: sanitizeResourcePath(event.blockedURI),
    });
  });

  // 3. bfcache restore check (spec §11).

  window.addEventListener("pageshow", (event) => {
    if (event.persisted) {
      void api.runtime
        .sendMessage({
          type: "kyverify:cs:bfcache-restore",
          ...(verifiedDocumentId !== null ? { documentId: verifiedDocumentId } : {}),
        })
        .then((res) => {
          const obj = res as { readonly verified?: boolean } | null;
          if (obj?.verified !== true) {
            closeBridgePorts();
          }
        })
        .catch(() => {
          closeBridgePorts();
        });
    }
  });

  // 4. One-time kyverify:hello -> private MessageChannel handshake (spec §4, §6).
  let handshakeCompleted = false;

  window.addEventListener("message", (event: MessageEvent<unknown>) => {
    if (handshakeCompleted || documentViolated) {
      return;
    }

    const hello = validatePageWindowMessageEvent({
      isTopFrame: window === window.top,
      eventSourceMatchesWindow: event.source === window,
      eventOrigin: event.origin,
      locationOrigin: window.location.origin,
      data: event.data,
    });
    if (hello === null) {
      return;
    }

    void api.runtime
      .sendMessage({ type: "kyverify:cs:hello" })
      .then((res) => {
        if (handshakeCompleted || documentViolated) {
          return;
        }
        const reply = res as {
          readonly ok?: boolean;
          readonly verified?: boolean;
          readonly documentId?: string;
          readonly status?: VerifiedPageStatus;
        } | null;
        if (reply?.ok !== true || reply.verified !== true || reply.status === undefined) {
          // Unverified / red / unknown documents get NO response.
          return;
        }
        if (typeof reply.documentId === "string" && reply.documentId.length > 0) {
          verifiedDocumentId = reply.documentId;
        }

        const bgPort = api.runtime.connect({ name: PAGE_PORT_NAME });
        const channel = new MessageChannel();
        const localPort = channel.port1;
        const pagePort = channel.port2;

        handshakeCompleted = true;
        activeBgPort = bgPort;
        activePagePort = localPort;

        bgPort.onMessage.addListener((bgResp) => {
          localPort.postMessage(bgResp as ExtensionPortResponse);
        });

        bgPort.onDisconnect.addListener(() => {
          localPort.close();
          activeBgPort = null;
          activePagePort = null;
        });

        localPort.onmessage = (portEvent: MessageEvent<unknown>) => {
          const parsedReq = parsePagePortRequest(portEvent.data);
          if (parsedReq === null) {
            return;
          }
          bgPort.postMessage(parsedReq);
        };
        localPort.start();

        const readyMessage: ExtensionReadyMessage = {
          type: "kyverify:ready",
          protocolVersion: NOTICE_PROTOCOL_VERSION,
          nonce: hello.nonce,
          status: reply.status,
        };
        window.postMessage(readyMessage, window.location.origin, [pagePort]);
      })
      .catch(() => {
        // Fail silently; page keeps showing "Code not verified".
      });
  });
}

initBridge();

/**
 * Isolated-world document_start content script injected ONLY on enrolled origins
 * (spec §3, §4, §6). It runs in every frame of an enrolled document, including the
 * about:blank frames it creates (Chrome), but subframes only report (1) and (2):
 * the handshake (4) is top frame only.
 *
 * Responsibilities:
 * 1. Detect any active service worker controller at document_start -> mismatch.
 * 2. Forward any securitypolicyviolation events (path-sanitized) -> mismatch, and
 *    any same-origin script with an integrity attribute that fails to load: on Chrome
 *    that is how a changed listed file shows (the browser refuses its bytes).
 * 3. Re-check verification state on bfcache restore (pageshow.persisted).
 * 4. Perform the one-time kyverify:hello -> MessageChannel handshake ONLY when
 *    background confirms this exact document is verified.
 * 5. Carry the background's own KyDrive API requests (protocol/relay.ts), top frame only.
 */

import { getExtensionApi } from "../background/api.js";
import { sanitizeResourcePath } from "../core/report.js";
import { base64ToBytes, bytesToBase64, toBufferSource } from "../core/bytes.js";
import type { ExtensionPort } from "../env/webextension.d.ts";
import {
  NOTICE_PROTOCOL_VERSION,
  parsePagePortRequest,
  validatePageWindowMessageEvent,
  type ExtensionPortResponse,
  type ExtensionReadyMessage,
  type VerifiedPageStatus,
} from "../protocol/notice-contract.js";
import {
  isBackgroundSender,
  pageVaultKeyNames,
  parseRelayFetch,
  parseRelayPageKey,
  RELAY_MAX_BODY,
  type RelayFetch,
  type RelayReply,
} from "../protocol/relay.js";

const PAGE_PORT_NAME = "kyverify-page-bridge";

function cookie(name: string): string {
  for (const part of document.cookie.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return decodeURIComponent(v.join("="));
  }
  return "";
}

async function relayFetch(req: RelayFetch): Promise<RelayReply> {
  const headers = new Headers(req.headers);
  // KyDrive's double-submit CSRF cookie (kydrive web/src/api.ts).
  const csrf = cookie("__Host-ky_csrf") || cookie("ky_csrf");
  if (req.session && req.method !== "GET" && csrf !== "") headers.set("X-CSRF-Token", csrf);
  const body = req.body === undefined ? undefined : base64ToBytes(req.body);
  if (body === null) return { ok: false };
  // The tab may have navigated since the background checked it: never send to another origin.
  if (location.origin !== req.origin) return { ok: false };
  const res = await fetch(new URL(req.path, req.origin), {
    method: req.method,
    headers,
    ...(body !== undefined ? { body: toBufferSource(body) } : {}),
    credentials: req.session ? "same-origin" : "omit",
    cache: "no-store",
    redirect: "error",
  });
  // Firefox: the body belongs to another compartment; a structured clone makes it ours.
  const bytes = new Uint8Array(structuredClone(await res.arrayBuffer()));
  if (bytes.length > RELAY_MAX_BODY) return { ok: false };
  return { ok: true, status: res.status, body: bytesToBase64(bytes) };
}

/** 5. The background's KyDrive requests (protocol/relay.ts); nothing else may send them. */
function initRelay(api: ReturnType<typeof getExtensionApi>, violated: () => boolean): void {
  const backgroundUrls = [api.runtime.getURL("background.js"), api.runtime.getURL("_generated_background_page.html")];
  api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    const fetchReq = parseRelayFetch(msg);
    const keyReq = fetchReq === null ? parseRelayPageKey(msg) : null;
    if (fetchReq === null && keyReq === null) return false;
    if (violated() || !isBackgroundSender(sender, api.runtime.id, backgroundUrls)) {
      sendResponse({ ok: false });
      return false;
    }
    if (keyReq !== null) {
      if (location.origin !== keyReq.origin) {
        sendResponse({ ok: false });
        return false;
      }
      const names = pageVaultKeyNames(keyReq.user);
      const present = names.some((n) => localStorage.getItem(n) !== null);
      if (keyReq.clear) for (const n of names) localStorage.removeItem(n);
      sendResponse({ ok: true, present } satisfies RelayReply);
      return false;
    }
    void relayFetch(fetchReq!).then(sendResponse, () => sendResponse({ ok: false } satisfies RelayReply));
    return true;
  });
}

function initBridge(): void {
  const api = getExtensionApi();
  const isTopFrame = window === window.top;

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

  // A listed script whose bytes changed fails its integrity check without a CSP event.
  document.addEventListener(
    "error",
    (event) => {
      const el = event.target;
      if (!(el instanceof HTMLScriptElement) || !el.hasAttribute("integrity") || el.src === "") {
        return;
      }
      let url: URL;
      try {
        url = new URL(el.src);
      } catch {
        return;
      }
      if (url.origin !== window.location.origin) {
        return;
      }
      documentViolated = true;
      closeBridgePorts();
      void api.runtime.sendMessage({
        type: "kyverify:cs:script-blocked",
        path: sanitizeResourcePath(el.src),
      });
    },
    true,
  );

  // A subframe (a second realm) reports violations and nothing else.
  if (!isTopFrame) {
    return;
  }
  initRelay(api, () => documentViolated);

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

    // On Firefox the page's object reaches this isolated world through an Xray
    // wrapper, whose prototype is not this realm's Object.prototype. A structured
    // clone gives a plain local copy (and refuses anything that isn't plain data).
    let data: unknown;
    try {
      data = structuredClone(event.data);
    } catch {
      return;
    }
    const hello = validatePageWindowMessageEvent({
      isTopFrame: window === window.top,
      eventSourceMatchesWindow: event.source === window,
      eventOrigin: event.origin,
      locationOrigin: window.location.origin,
      data,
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
          let reqData: unknown;
          try {
            reqData = structuredClone(portEvent.data); // Firefox Xray: see the hello above
          } catch {
            return;
          }
          const parsedReq = parsePagePortRequest(reqData);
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

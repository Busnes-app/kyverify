/**
 * Frozen v1 page <-> Zentri.me Verify (KyVerify) detection and status contract (spec §4, §6).
 *
 * Handshake:
 * 1. Page (top frame, enrolled origin) calls:
 *      window.postMessage({ type: "kyverify:hello", protocolVersion: 1, nonce }, location.origin)
 * 2. Content script checks event.source === window, event.origin === location.origin,
 *    top frame, enrolled origin, and asks background whether this exact document is verified.
 * 3. ONLY if the document is verified, content script creates a MessageChannel,
 *    retains port1, and replies via window.postMessage(readyMsg, location.origin, [port2]).
 *    Non-enrolled origins and unverified/red documents receive NO reply.
 * 4. Subsequent Phase 1 requests travel solely on the private MessagePort.
 */

import type { KyAppId, ReleaseChannel } from "../config/origins.js";
import type { SupportedBrowserKind } from "../core/copy.js";

export const NOTICE_PROTOCOL_VERSION = 1 as const;
export const MAX_PAGE_MESSAGE_BYTES = 4096;

const NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/;
const REQUEST_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

export interface PageHelloMessage {
  readonly type: "kyverify:hello";
  readonly protocolVersion: typeof NOTICE_PROTOCOL_VERSION;
  readonly nonce: string;
}

export interface VerifiedPageStatus {
  readonly verified: true;
  readonly browser: SupportedBrowserKind;
  readonly app: KyAppId;
  readonly version: string;
  readonly channel: ReleaseChannel;
  readonly sequence: number;
  readonly commit: string;
  readonly noticeCopy: string;
  readonly chromeHtmlCssLimit: boolean;
}

export interface ExtensionReadyMessage {
  readonly type: "kyverify:ready";
  readonly protocolVersion: typeof NOTICE_PROTOCOL_VERSION;
  readonly nonce: string;
  readonly status: VerifiedPageStatus;
}

export type PagePortRequest = {
  readonly id: string;
  readonly verb: "get-status";
};

export type ExtensionPortResponse =
  | { readonly id: string; readonly ok: true; readonly status: VerifiedPageStatus }
  | { readonly id: string; readonly ok: false; readonly error: string };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

export function estimateMessageSize(value: unknown): number | null {
  try {
    return JSON.stringify(value).length;
  } catch {
    return null;
  }
}

export function parsePageHelloMessage(raw: unknown): PageHelloMessage | null {
  if (!isPlainObject(raw)) {
    return null;
  }
  const size = estimateMessageSize(raw);
  if (size === null || size > MAX_PAGE_MESSAGE_BYTES) {
    return null;
  }
  const keys = Object.keys(raw);
  if (keys.length !== 3) {
    return null;
  }
  if (raw["type"] !== "kyverify:hello") {
    return null;
  }
  if (raw["protocolVersion"] !== NOTICE_PROTOCOL_VERSION) {
    return null;
  }
  const nonce = raw["nonce"];
  if (typeof nonce !== "string" || !NONCE_RE.test(nonce)) {
    return null;
  }
  return {
    type: "kyverify:hello",
    protocolVersion: NOTICE_PROTOCOL_VERSION,
    nonce,
  };
}

export function parsePagePortRequest(raw: unknown): PagePortRequest | null {
  if (!isPlainObject(raw)) {
    return null;
  }
  const size = estimateMessageSize(raw);
  if (size === null || size > MAX_PAGE_MESSAGE_BYTES) {
    return null;
  }
  const keys = Object.keys(raw);
  if (keys.length !== 2) {
    return null;
  }
  const id = raw["id"];
  const verb = raw["verb"];
  if (typeof id !== "string" || !REQUEST_ID_RE.test(id)) {
    return null;
  }
  if (verb !== "get-status") {
    return null;
  }
  return { id, verb };
}

/**
 * Pure check for a window "message" event coming from the server page into the
 * isolated-world content script (spec §6).
 */
export function validatePageWindowMessageEvent(params: {
  readonly isTopFrame: boolean;
  readonly eventSourceMatchesWindow: boolean;
  readonly eventOrigin: string;
  readonly locationOrigin: string;
  readonly data: unknown;
}): PageHelloMessage | null {
  if (!params.isTopFrame) {
    return null;
  }
  if (!params.eventSourceMatchesWindow) {
    return null;
  }
  if (params.eventOrigin !== params.locationOrigin || !params.locationOrigin.startsWith("https://")) {
    return null;
  }
  return parsePageHelloMessage(params.data);
}

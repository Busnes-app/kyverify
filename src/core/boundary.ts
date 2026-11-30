/**
 * Pure boundary validation, per-document verdict tracking, and per-tab/verb
 * rate limiting (spec §3, §4, §6, §11).
 *
 * Keeps all security decisions in pure functions testable without browser APIs.
 */

import type { EnrolledOrigin, KyAppId, ReleaseChannel } from "../config/origins.js";
import type { MismatchKind } from "./report.js";

export type DocumentVerdictState =
  | {
      readonly kind: "unknown";
      readonly origin: string;
      readonly app: KyAppId;
      readonly channel?: ReleaseChannel;
    }
  | {
      readonly kind: "verified";
      readonly origin: string;
      readonly app: KyAppId;
      readonly version: string;
      readonly channel: ReleaseChannel;
      readonly sequence: number;
      /**
       * Complete set of release sequences permitted by the enforcement policy
       * active when this document loaded (exact single sequence on Firefox;
       * full enforced DNR release set on Chrome/Edge). Used to invalidate
       * conservatively whenever a floor increase retires any permitted release.
       */
      readonly permittedSequences: readonly number[];
      readonly commit: string;
      readonly officialKyRelease: boolean;
    }
  | {
      readonly kind: "outdated-release";
      readonly origin: string;
      readonly app: KyAppId;
      readonly channel: ReleaseChannel;
      readonly sequence: number;
      readonly effectiveFloor: number;
      readonly reason: string;
    }
  | {
      readonly kind: "permission-missing";
      readonly origin: string;
      readonly app: KyAppId;
      readonly channel?: ReleaseChannel;
      readonly reason: string;
    }
  | {
      readonly kind: "mismatch";
      readonly origin: string;
      readonly app: KyAppId;
      readonly channel?: ReleaseChannel;
      readonly mismatchKind: MismatchKind;
      readonly recordId: string;
      readonly reason: string;
    };

export interface DocumentKey {
  readonly tabId: number;
  /** Chrome/Edge documentId when present; Firefox uses frame-scoped navigation key. */
  readonly documentId: string;
}

export function formatDocumentKey(key: DocumentKey): string {
  return `${key.tabId}:${key.documentId}`;
}

/**
 * Tracks verdicts strictly per document (never carried across navigations).
 */
export class DocumentVerdictStore {
  private readonly byDoc = new Map<string, DocumentVerdictState>();
  private readonly activeDocByTab = new Map<number, string>();

  setVerdict(key: DocumentKey, state: DocumentVerdictState): void {
    const fullKey = formatDocumentKey(key);
    this.byDoc.set(fullKey, state);
    this.activeDocByTab.set(key.tabId, key.documentId);
  }

  /**
   * Reset a tab's active document on navigation commit so a prior verdict
   * can NEVER carry over to a new navigation. Preserves an early mismatch
   * recorded at document_start for the exact same (tabId, documentId).
   */
  resetForNavigation(
    key: DocumentKey,
    origin: string,
    app: KyAppId,
    channel?: ReleaseChannel,
  ): void {
    const prevDocId = this.activeDocByTab.get(key.tabId);
    if (prevDocId !== undefined && prevDocId !== key.documentId) {
      this.byDoc.delete(formatDocumentKey({ tabId: key.tabId, documentId: prevDocId }));
    }
    const existingSameDoc = this.byDoc.get(formatDocumentKey(key));
    if (existingSameDoc?.kind === "mismatch" && existingSameDoc.origin === origin) {
      this.activeDocByTab.set(key.tabId, key.documentId);
      return;
    }
    this.setVerdict(
      key,
      channel !== undefined
        ? { kind: "unknown", origin, app, channel }
        : { kind: "unknown", origin, app },
    );
  }

  getVerdict(key: DocumentKey): DocumentVerdictState | null {
    return this.byDoc.get(formatDocumentKey(key)) ?? null;
  }

  getActiveTabVerdict(tabId: number): DocumentVerdictState | null {
    const docId = this.activeDocByTab.get(tabId);
    if (docId === undefined) {
      return null;
    }
    return this.byDoc.get(formatDocumentKey({ tabId, documentId: docId })) ?? null;
  }

  getActiveDocumentId(tabId: number): string | null {
    return this.activeDocByTab.get(tabId) ?? null;
  }

  clearTab(tabId: number): void {
    const docId = this.activeDocByTab.get(tabId);
    if (docId !== undefined) {
      this.byDoc.delete(formatDocumentKey({ tabId, documentId: docId }));
    }
    this.activeDocByTab.delete(tabId);
    // Clean any remaining entries for this tab.
    const prefix = `${tabId}:`;
    for (const k of this.byDoc.keys()) {
      if (k.startsWith(prefix)) {
        this.byDoc.delete(k);
      }
    }
  }

  /**
   * Invalidate all open verified document verdicts for an app/channel whose
   * sequence is now below a newly observed rollback floor. Returns the affected
   * tabs and their replacement outdated-release verdicts so badges update too.
   */
  invalidateVerifiedBelowFloor(
    app: KyAppId,
    channel: ReleaseChannel,
    effectiveFloor: number,
  ): Array<{ readonly tabId: number; readonly verdict: DocumentVerdictState }> {
    const updated: Array<{ readonly tabId: number; readonly verdict: DocumentVerdictState }> = [];
    for (const [fullKey, state] of this.byDoc.entries()) {
      if (state.kind !== "verified" || state.app !== app || state.channel !== channel) {
        continue;
      }
      const retiredSeq = state.permittedSequences.find((seq) => seq < effectiveFloor);
      const lowestSeq = retiredSeq ?? (state.sequence < effectiveFloor ? state.sequence : null);
      if (lowestSeq !== null) {
        const replacement: DocumentVerdictState = {
          kind: "outdated-release",
          origin: state.origin,
          app: state.app,
          channel: state.channel,
          sequence: lowestSeq,
          effectiveFloor,
          reason: `release sequence ${lowestSeq} permitted by document policy fell below updated rollback floor ${effectiveFloor}`,
        };
        this.byDoc.set(fullKey, replacement);
        const colonIdx = fullKey.indexOf(":");
        const tabId = Number.parseInt(fullKey.slice(0, colonIdx), 10);
        if (
          Number.isSafeInteger(tabId) &&
          this.activeDocByTab.get(tabId) === fullKey.slice(colonIdx + 1)
        ) {
          updated.push({ tabId, verdict: replacement });
        }
      }
    }
    return updated;
  }

  /**
   * Transition every tracked document on the given origins to "permission-missing"
   * so missing or revoked host permission immediately revokes any "verified" state.
   * Returns active tabs and their replacement verdicts for toolbar badge updates.
   */
  markPermissionMissingForOrigins(
    origins: ReadonlySet<string>,
    reason: string,
  ): Array<{ readonly tabId: number; readonly verdict: DocumentVerdictState }> {
    const updated: Array<{ readonly tabId: number; readonly verdict: DocumentVerdictState }> = [];
    for (const [fullKey, state] of this.byDoc.entries()) {
      if (!origins.has(state.origin)) {
        continue;
      }
      const replacement: DocumentVerdictState =
        state.channel !== undefined
          ? {
              kind: "permission-missing",
              origin: state.origin,
              app: state.app,
              channel: state.channel,
              reason,
            }
          : {
              kind: "permission-missing",
              origin: state.origin,
              app: state.app,
              reason,
            };
      this.byDoc.set(fullKey, replacement);
      const colonIdx = fullKey.indexOf(":");
      const tabId = Number.parseInt(fullKey.slice(0, colonIdx), 10);
      if (
        Number.isSafeInteger(tabId) &&
        this.activeDocByTab.get(tabId) === fullKey.slice(colonIdx + 1)
      ) {
        updated.push({ tabId, verdict: replacement });
      }
    }
    return updated;
  }

  /**
   * Reset open "permission-missing" verdicts on newly permitted origins to
   * "unknown" (never "verified") so the user knows to reload under active rules.
   */
  resetPermissionMissingForOrigins(
    origins: ReadonlySet<string>,
  ): Array<{ readonly tabId: number; readonly verdict: DocumentVerdictState }> {
    const updated: Array<{ readonly tabId: number; readonly verdict: DocumentVerdictState }> = [];
    for (const [fullKey, state] of this.byDoc.entries()) {
      if (state.kind !== "permission-missing" || !origins.has(state.origin)) {
        continue;
      }
      const replacement: DocumentVerdictState =
        state.channel !== undefined
          ? {
              kind: "unknown",
              origin: state.origin,
              app: state.app,
              channel: state.channel,
            }
          : {
              kind: "unknown",
              origin: state.origin,
              app: state.app,
            };
      this.byDoc.set(fullKey, replacement);
      const colonIdx = fullKey.indexOf(":");
      const tabId = Number.parseInt(fullKey.slice(0, colonIdx), 10);
      if (
        Number.isSafeInteger(tabId) &&
        this.activeDocByTab.get(tabId) === fullKey.slice(colonIdx + 1)
      ) {
        updated.push({ tabId, verdict: replacement });
      }
    }
    return updated;
  }

  /**
   * Return all tracked origins currently held in open verdicts.
   */
  getTrackedOrigins(): Set<string> {
    const origins = new Set<string>();
    for (const state of this.byDoc.values()) {
      origins.add(state.origin);
    }
    return origins;
  }

  /**
   * Clear any open document verdict whose origin is no longer enrolled or whose
   * app/channel no longer matches the current enrollment (e.g. beta -> stable
   * or managed policy update). Returns affected active tab IDs for badge reset.
   */
  invalidateUnmatchedEnrollments(
    enrolledOrigins: ReadonlyMap<string, EnrolledOrigin>,
  ): number[] {
    const affectedTabs: number[] = [];
    for (const [fullKey, state] of this.byDoc.entries()) {
      const enrolled = enrolledOrigins.get(state.origin);
      const channelMismatch =
        enrolled !== undefined &&
        state.channel !== undefined &&
        state.channel !== enrolled.channel;
      if (enrolled === undefined || state.app !== enrolled.app || channelMismatch) {
        this.byDoc.delete(fullKey);
        const colonIdx = fullKey.indexOf(":");
        const tabId = Number.parseInt(fullKey.slice(0, colonIdx), 10);
        const docId = fullKey.slice(colonIdx + 1);
        if (Number.isSafeInteger(tabId) && this.activeDocByTab.get(tabId) === docId) {
          this.activeDocByTab.delete(tabId);
          affectedTabs.push(tabId);
        }
      }
    }
    return affectedTabs;
  }
}

export interface SenderContext {
  readonly extensionId: string;
  readonly senderId: string | undefined;
  readonly senderOrigin: string | undefined;
  readonly frameId: number | undefined;
  readonly tabId: number | undefined;
  readonly documentId: string | undefined;
  /** True on Chrome/Edge where sender.documentId is mandatory. */
  readonly requireDocumentId: boolean;
}

export type BoundaryAuthResult =
  | {
      readonly ok: true;
      readonly tabId: number;
      readonly documentId: string;
      readonly origin: string;
      readonly enrolled: EnrolledOrigin;
      readonly verdict: Extract<DocumentVerdictState, { readonly kind: "verified" }>;
    }
  | { readonly ok: false; readonly reason: string };

/**
 * Authorize a message from the content script to the background for a verified page.
 * Enforces every invariant in spec §6 ("The boundary between KyVerify and the page"):
 * - sender.id === runtime.id
 * - sender.frameId === 0 (top frame only)
 * - sender.origin is enrolled
 * - exact document verdict is "verified" and matches sender.origin
 */
export function authorizeVerifiedPageSender(params: {
  readonly sender: SenderContext;
  readonly enrolledOrigins: ReadonlyMap<string, EnrolledOrigin>;
  readonly verdicts: DocumentVerdictStore;
}): BoundaryAuthResult {
  const { sender, enrolledOrigins, verdicts } = params;

  if (sender.senderId !== sender.extensionId) {
    return { ok: false, reason: "sender-id-mismatch" };
  }
  if (sender.frameId !== 0) {
    return { ok: false, reason: "not-top-frame" };
  }
  if (sender.tabId === undefined || sender.tabId < 0) {
    return { ok: false, reason: "missing-tab-id" };
  }
  if (sender.senderOrigin === undefined) {
    return { ok: false, reason: "missing-sender-origin" };
  }
  const enrolled = enrolledOrigins.get(sender.senderOrigin);
  if (enrolled === undefined) {
    return { ok: false, reason: "origin-not-enrolled" };
  }

  let docId: string;
  if (sender.requireDocumentId) {
    if (sender.documentId === undefined || sender.documentId.length === 0) {
      return { ok: false, reason: "missing-document-id" };
    }
    docId = sender.documentId;
  } else {
    const active = sender.documentId ?? verdicts.getActiveDocumentId(sender.tabId);
    if (active === null || active.length === 0) {
      return { ok: false, reason: "no-active-document" };
    }
    docId = active;
  }

  const verdict = verdicts.getVerdict({ tabId: sender.tabId, documentId: docId });
  if (verdict === null) {
    return { ok: false, reason: "unknown-document" };
  }
  if (verdict.origin !== sender.senderOrigin || verdict.app !== enrolled.app) {
    return { ok: false, reason: "verdict-origin-mismatch" };
  }
  if (verdict.kind !== "verified") {
    return { ok: false, reason: `document-not-verified:${verdict.kind}` };
  }
  if (verdict.channel !== enrolled.channel) {
    return { ok: false, reason: "verdict-channel-mismatch" };
  }

  return {
    ok: true,
    tabId: sender.tabId,
    documentId: docId,
    origin: sender.senderOrigin,
    enrolled,
    verdict,
  };
}

/**
 * Sliding-window per-(tabId, verb) rate limiter (spec §6).
 */
export class VerbRateLimiter {
  private readonly buckets = new Map<string, number[]>();

  constructor(
    private readonly maxRequests: number,
    private readonly windowMs: number,
  ) {}

  allow(tabId: number, verb: string, nowMs: number): boolean {
    const key = `${tabId}:${verb}`;
    const cutoff = nowMs - this.windowMs;
    const prev = this.buckets.get(key) ?? [];
    const fresh = prev.filter((ts) => ts > cutoff);
    if (fresh.length >= this.maxRequests) {
      this.buckets.set(key, fresh);
      return false;
    }
    fresh.push(nowMs);
    this.buckets.set(key, fresh);
    return true;
  }

  clearTab(tabId: number): void {
    const prefix = `${tabId}:`;
    for (const k of this.buckets.keys()) {
      if (k.startsWith(prefix)) {
        this.buckets.delete(k);
      }
    }
  }
}

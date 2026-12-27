/**
 * Krotri Verify (KyVerify) MV3 background controller (Chrome, Edge, desktop Firefox).
 *
 * Extracted from main.ts so lifecycle, initialization serialization, Firefox
 * filter-to-commit coordination, and bounded manifest refresh are directly
 * unit-tested without browser globals.
 */

import {
  extractHttpsOrigin,
  isBuiltinHostedOrigin,
  isKyAppId,
  isReleaseChannel,
  MAX_VERIFIED_URL_LENGTH,
  normalizeHttpsOrigin,
  originToMatchPattern,
  resolveEnrolledOrigins,
  type EnrolledOrigin,
  type KyAppId,
  type ReleaseChannel,
} from "../config/origins.js";
import {
  DEFAULT_REPORT_ENDPOINT_PINS,
  DEFAULT_TRUST_ANCHORS,
  RELEASE_FEED_BASE_URL,
  type ReportEndpointPins,
} from "../config/pins.js";
import {
  authorizeVerifiedPageSender,
  DocumentVerdictStore,
  VerbRateLimiter,
  type DocumentVerdictState,
  type SenderContext,
} from "../core/boundary.js";
import { getVerifiedNoticeCopy, type SupportedBrowserKind } from "../core/copy.js";
import {
  classifyResourceType,
  isPathListedInManifests,
  lookupExpectedHash,
} from "../core/firefox-verifier.js";
import { KeyCoreClient } from "./keycore.js";
import { KyDriveLink } from "./kydrive-link.js";
import { EMPTY_MANAGED_CONFIG, type ManagedConfig } from "../core/managed-config.js";
import {
  floorKey,
  type SignedReleaseEnvelope,
  type TrustAnchors,
  type VerifiedRelease,
} from "../core/manifest.js";
import {
  buildZentriReportPayload,
  generateReportId,
  isEligibleForZentriReport,
  sanitizeResourcePath,
  type LocalMismatchRecord,
  type MismatchKind,
  type MismatchResource,
  type RateLimitEntry,
  type ZentriReportPreference,
} from "../core/report.js";
import type {
  ExtensionMessageSender,
  ExtensionPort,
  WebExtensionApi,
  WebRequestDetails,
} from "../env/webextension.d.ts";
import {
  parsePagePortRequest,
  type ExtensionPortResponse,
  type VerifiedPageStatus,
} from "../protocol/notice-contract.js";
import { detectBrowserInfo } from "./api.js";
import {
  MISMATCH_NOTIFICATION_PREFIX,
  showMismatchNotification,
  updateTabBadge,
} from "./badge.js";
import { syncDnrRules } from "./dnr.js";
import { installFirefoxVerifiers } from "./firefox-filter.js";
import { fetchAndVerifyReleasesForOrigin, type FetchLike } from "./manifest-fetcher.js";
import { sendEnterpriseReport, sendOptInZentriReport } from "./reporting.js";
import {
  loadManagedConfig,
  loadPersistedState,
  saveCachedEnvelopes,
  saveFirstRunDismissed,
  saveFloors,
  saveMismatchRecords,
  saveUserOrigins,
  saveZentriPreference,
  saveZentriRateHistory,
} from "./storage.js";
import {
  clearOriginServiceWorkersAndCache,
  syncEnrolledContentScripts,
} from "./sw-cache.js";

const PAGE_PORT_NAME = "kyverify-page-bridge";
const VERB_RATE_LIMIT_MAX = 60;
const VERB_RATE_LIMIT_WINDOW_MS = 60_000;

/** Minimum interval between automatic per-origin manifest refreshes on navigation. */
export const MANIFEST_REFRESH_INTERVAL_MS = 5 * 60 * 1000;
export const MANIFEST_RETRY_INTERVAL_MS = 30 * 1000;
export const MAX_CACHED_ENVELOPES_PER_CHANNEL = 8;

interface OriginVerificationSummary {
  readonly accepted: readonly VerifiedRelease[];
  readonly outdatedFloor?: { readonly sequence: number; readonly effectiveFloor: number };
  readonly lastFailure?: { readonly kind: MismatchKind; readonly reason: string };
}

type HostPermissionStatus = "granted" | "denied" | "error";

export interface ControllerOptions {
  readonly trustAnchors?: TrustAnchors;
  readonly reportPins?: ReportEndpointPins;
  readonly browserInfo?: { readonly name: SupportedBrowserKind; readonly majorVersion: string };
  readonly fetchFn?: FetchLike;
  readonly feedBaseUrl?: string;
  readonly nowMs?: () => number;
  readonly refreshIntervalMs?: number;
  readonly retryIntervalMs?: number;
}

interface InstalledOriginPolicy {
  readonly generation: number;
  readonly app: KyAppId;
  readonly channel: ReleaseChannel;
  readonly permittedSequences: readonly number[];
}

interface PendingMainFramePolicy {
  readonly origin: string;
  readonly url: string;
  readonly requestId: string;
  readonly app: KyAppId | null;
  readonly channel: ReleaseChannel | null;
  readonly startGeneration: number;
  readonly startPermittedSequences: readonly number[];
  headersReceived: boolean;
  headersGeneration: number | null;
  headersPermittedSequences: readonly number[] | null;
  uncertain: boolean;
}

export class KyVerifyController {
  private readonly verdicts = new DocumentVerdictStore();
  private readonly verbLimiter = new VerbRateLimiter(VERB_RATE_LIMIT_MAX, VERB_RATE_LIMIT_WINDOW_MS);
  private readonly browserInfo: { readonly name: SupportedBrowserKind; readonly majorVersion: string };
  private readonly isFirefox: boolean;
  /** The key worker (design §6); part (b)'s device link and page verbs call it. */
  readonly keyCore: KeyCoreClient;
  /** KyDrive device link, driven by KyVerify's link page (kydrive-link.ts). */
  readonly kydriveLink: KyDriveLink;
  private readonly trustAnchors: TrustAnchors;
  private readonly reportPins: ReportEndpointPins;
  private readonly fetchFn: FetchLike;
  private readonly feedBaseUrl: string;
  private readonly nowMs: () => number;
  private readonly refreshIntervalMs: number;
  private readonly retryIntervalMs: number;

  private managedConfig: ManagedConfig = EMPTY_MANAGED_CONFIG;
  private userOrigins: EnrolledOrigin[] = [];
  private enrolledOrigins = resolveEnrolledOrigins([], []);
  private grantedEnrolledOrigins = new Map<string, EnrolledOrigin>();
  private staleUserOriginsPruned = false;
  private activePortsByOrigin = new Map<
    string,
    Set<{ readonly port: ExtensionPort; readonly tabId: number; readonly documentId: string }>
  >();
  private floors: Record<string, number> = {};
  private highestSeen: Record<string, number> = {};
  private cachedEnvelopes: Record<string, readonly SignedReleaseEnvelope[]> = {};
  private verifiedByOrigin = new Map<string, readonly VerifiedRelease[]>();
  private summaryByOrigin = new Map<string, OriginVerificationSummary>();
  private lastRefreshByOrigin = new Map<string, number>();
  private inFlightRefreshByOrigin = new Map<string, Promise<boolean>>();
  private inFlightActivationByOrigin = new Map<string, Promise<boolean>>();
  private mismatchRecords: LocalMismatchRecord[] = [];
  private enterpriseDeliveryInFlight = new Set<string>();
  private zentriAutoPending = new Set<string>();
  private zentriDispatchState = new Map<string, "sending" | "sent" | "declined">();
  private zentriSendQueue: Promise<void> = Promise.resolve();
  private zentriPrefQueue: Promise<void> = Promise.resolve();
  private mismatchSaveQueue: Promise<void> = Promise.resolve();
  private userOriginsQueue: Promise<void> = Promise.resolve();
  private zentriPreference: ZentriReportPreference = "ask";
  private zentriRateHistory: RateLimitEntry[] = [];
  private firstRunDismissed = false;
  private firefoxSpkiBroken = false;
  private initPromise: Promise<void> | null = null;
  private enrollmentPromise: Promise<void> | null = null;
  private enrollmentLoaded = false;
  private initCompleted = false;
  private dnrInstalledReady = false;
  private dnrSyncPromise: Promise<void> | null = null;
  private dnrSyncDirty = false;
  private dnrSyncInFlight = false;
  private dnrSyncNeedsRetry = false;
  private contentScriptSyncPromise: Promise<void> | null = null;
  private contentScriptSyncDirty = false;
  private dnrGeneration = 0;
  private installedDnrByOrigin = new Map<string, InstalledOriginPolicy>();
  private pendingMainFramePolicyByTab = new Map<number, PendingMainFramePolicy>();
  private inFlightFirefoxMainFrameByTab = new Map<
    number,
    {
      readonly documentId: string;
      readonly origin: string;
      readonly app: KyAppId;
      readonly channel: ReleaseChannel;
    }
  >();
  private pendingFirefoxCommitByTab = new Map<
    number,
    {
      readonly documentId: string;
      readonly origin: string;
      readonly url: string;
      readonly app: KyAppId;
      readonly channel: ReleaseChannel;
      committed: boolean;
      pendingVerified: VerifiedRelease | null;
    }
  >();
  private firefoxUsedSequencesByTab = new Map<
    number,
    { readonly documentId: string; readonly sequences: Set<number> }
  >();
  private mainFrameCommitSeqByTab = new Map<number, number>();
  private supersededChromeNavsByTab = new Map<
    number,
    Array<{ readonly url: string; readonly requestId: string }>
  >();
  private supersededFirefoxNavsByTab = new Map<
    number,
    Array<{ readonly url: string; readonly documentId: string }>
  >();
  private clearedDocIds = new Set<string>();
  private navCounter = 0;

  constructor(
    private readonly api: WebExtensionApi,
    options: ControllerOptions = {},
  ) {
    this.trustAnchors = options.trustAnchors ?? DEFAULT_TRUST_ANCHORS;
    this.reportPins = options.reportPins ?? DEFAULT_REPORT_ENDPOINT_PINS;
    this.browserInfo = options.browserInfo ?? detectBrowserInfo();
    this.isFirefox = this.browserInfo.name === "firefox";
    this.keyCore = new KeyCoreClient(api, this.isFirefox, () => this.managedConfig.require_unlock_passphrase);
    this.kydriveLink = new KyDriveLink({
      keyCore: (req) => this.keyCore.call(req),
      relay: (tabId, msg) => {
        // The top frame only; on Chrome, only the document whose verdict was checked.
        const doc = this.verdicts.getActiveDocumentId(tabId);
        const chromeDoc = !this.isFirefox && doc !== null && !doc.startsWith("nav-") ? { documentId: doc } : {};
        return this.api.tabs.sendMessage(tabId, msg, { frameId: 0, ...chromeDoc });
      },
      verifiedOrigin: (tabId) => this.verifiedKyDriveOrigin(tabId),
    });
    this.fetchFn = options.fetchFn ?? globalThis.fetch.bind(globalThis);
    this.feedBaseUrl = options.feedBaseUrl ?? RELEASE_FEED_BASE_URL;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.refreshIntervalMs = options.refreshIntervalMs ?? MANIFEST_REFRESH_INTERVAL_MS;
    this.retryIntervalMs = options.retryIntervalMs ?? MANIFEST_RETRY_INTERVAL_MS;
  }

  /**
   * Check whether the browser currently grants host permission for the given
   * HTTPS origin. Distinguishes confirmed missing grants ("denied") from
   * transient permissions API errors ("error") so callers fail closed on both
   * while pruning saved user enrollments only when revocation is confirmed.
   */
  private async checkHostPermissionStatus(origin: string): Promise<HostPermissionStatus> {
    const pattern = originToMatchPattern(origin);
    if (pattern === null) {
      return "denied";
    }
    if (this.api.permissions === undefined) {
      return "error";
    }
    try {
      return (await this.api.permissions.contains({ origins: [pattern] })) ? "granted" : "denied";
    } catch {
      return "error";
    }
  }

  private async computeGrantedEnrolledOrigins(
    enrolled: ReadonlyMap<string, EnrolledOrigin>,
  ): Promise<Map<string, EnrolledOrigin>> {
    const entries = [...enrolled.values()];
    const checks = await Promise.all(
      entries.map(async (entry) => ({
        entry,
        status: await this.checkHostPermissionStatus(entry.origin),
      })),
    );
    const granted = new Map<string, EnrolledOrigin>();
    for (const item of checks) {
      if (item.status === "granted") {
        granted.set(item.entry.origin, item.entry);
      }
    }
    return granted;
  }

  private disconnectPortsForOrigin(origin: string): void {
    const entries = this.activePortsByOrigin.get(origin);
    if (entries === undefined) {
      return;
    }
    this.activePortsByOrigin.delete(origin);
    for (const entry of entries) {
      try {
        entry.port.disconnect();
      } catch {
        // Port may already be disconnected.
      }
    }
  }

  private disconnectPortsForTab(tabId: number, documentId?: string): void {
    for (const [origin, entries] of this.activePortsByOrigin.entries()) {
      for (const entry of [...entries]) {
        if (entry.tabId === tabId && (documentId === undefined || entry.documentId === documentId)) {
          entries.delete(entry);
          try {
            entry.port.disconnect();
          } catch {
            // Port may already be disconnected.
          }
        }
      }
      if (entries.size === 0) {
        this.activePortsByOrigin.delete(origin);
      }
    }
  }

  private clearOriginRuntimeState(origin: string): void {
    this.verifiedByOrigin.delete(origin);
    this.summaryByOrigin.delete(origin);
    this.lastRefreshByOrigin.delete(origin);
    this.inFlightRefreshByOrigin.delete(origin);
    for (const [tabId, pending] of this.pendingMainFramePolicyByTab.entries()) {
      if (pending.origin === origin) {
        this.pendingMainFramePolicyByTab.delete(tabId);
      }
    }
    for (const [tabId, inFlight] of this.inFlightFirefoxMainFrameByTab.entries()) {
      if (inFlight.origin === origin) {
        this.inFlightFirefoxMainFrameByTab.delete(tabId);
      }
    }
    for (const [tabId, pending] of this.pendingFirefoxCommitByTab.entries()) {
      if (pending.origin === origin) {
        this.pendingFirefoxCommitByTab.delete(tabId);
        this.firefoxUsedSequencesByTab.delete(tabId);
      }
    }
  }

  /**
   * Fast local enrollment loader (storage.local + storage.managed + local
   * permissions.contains only, no network I/O). Used by Firefox blocking
   * request listeners so non-enrolled or ungranted origins never wait on
   * manifest fetches and never attach a StreamFilter.
   */
  private loadEnrollment(): Promise<void> {
    if (this.enrollmentPromise !== null) {
      return this.enrollmentPromise;
    }
    const run = (async () => {
      const [persisted, managed] = await Promise.all([
        loadPersistedState(this.api),
        loadManagedConfig(this.api),
      ]);

      this.managedConfig = managed;
      const userPermChecks = await Promise.all(
        persisted.userOrigins.map(async (entry) => ({
          entry,
          status: await this.checkHostPermissionStatus(entry.origin),
        })),
      );
      const activeUserOrigins: EnrolledOrigin[] = [];
      for (const item of userPermChecks) {
        if (item.status === "denied") {
          this.staleUserOriginsPruned = true;
        } else {
          // Preserve enrollments on transient permissions API errors;
          // computeGrantedEnrolledOrigins below still keeps verification
          // disabled (fail-closed) until a check returns "granted".
          activeUserOrigins.push(item.entry);
        }
      }
      this.userOrigins = activeUserOrigins;
      this.floors = { ...persisted.floors };
      this.highestSeen = { ...persisted.highestSeen };
      this.cachedEnvelopes = { ...persisted.cachedEnvelopes };
      this.mismatchRecords = [...persisted.mismatchRecords];
      this.zentriPreference = persisted.zentriPreference;
      this.zentriRateHistory = [...persisted.zentriRateHistory];
      this.firstRunDismissed = persisted.firstRunDismissed;

      this.enrolledOrigins = resolveEnrolledOrigins(this.managedConfig.origins, this.userOrigins);
      this.grantedEnrolledOrigins = await this.computeGrantedEnrolledOrigins(this.enrolledOrigins);
      this.enrollmentLoaded = true;
    })().catch((err: unknown) => {
      this.enrollmentPromise = null;
      throw err;
    });
    this.enrollmentPromise = run;
    return run;
  }

  /**
   * Serialized initialization: every concurrent caller awaits the exact same
   * promise until storage loading, manifest verification, and rule sync finish.
   * If initialization fails, the promise clears so a subsequent call can retry.
   */
  init(): Promise<void> {
    if (this.initPromise !== null) {
      return this.initPromise;
    }
    const run = this.runInit().catch((err: unknown) => {
      this.initPromise = null;
      throw err;
    });
    this.initPromise = run;
    return run;
  }

  private persistMismatchRecords(): Promise<void> {
    const prev = this.mismatchSaveQueue;
    let release!: () => void;
    this.mismatchSaveQueue = new Promise<void>((resolve) => {
      release = resolve;
    });
    return prev
      .then(() => saveMismatchRecords(this.api, [...this.mismatchRecords]))
      .finally(() => {
        release();
      });
  }

  private updateZentriPreference(pref: ZentriReportPreference): Promise<void> {
    const prev = this.zentriPrefQueue;
    let release!: () => void;
    this.zentriPrefQueue = new Promise<void>((resolve) => {
      release = resolve;
    });
    return prev
      .then(async () => {
        await saveZentriPreference(this.api, pref);
        this.zentriPreference = pref;
      })
      .finally(() => {
        release();
      });
  }

  private enqueueZentriSend<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.zentriSendQueue;
    let release!: () => void;
    this.zentriSendQueue = new Promise<void>((resolve) => {
      release = resolve;
    });
    return prev.then(fn).finally(() => {
      release();
    });
  }

  private withUserOriginsLock<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.userOriginsQueue;
    let release!: () => void;
    this.userOriginsQueue = new Promise<void>((resolve) => {
      release = resolve;
    });
    return prev.then(fn).finally(() => {
      release();
    });
  }

  /**
   * Serialized DNR rule synchronization.
   * Each pass publishes installed-policy metadata strictly from the immutable
   * snapshot that succeeded in updateDynamicRules, never from live state that
   * may have mutated while updateDynamicRules was awaiting.
   */
  private syncEnforcementRules(): Promise<void> {
    this.dnrSyncDirty = true;
    if (this.dnrSyncPromise !== null) {
      return this.dnrSyncPromise;
    }
    const run = (async () => {
      while (this.dnrSyncDirty) {
        this.dnrSyncDirty = false;
        this.dnrSyncNeedsRetry = false;
        this.dnrSyncInFlight = true;
        // Any in-flight navigation whose response headers have not yet been
        // observed while DNR rules are mutating has an uncertain loading policy.
        for (const pending of this.pendingMainFramePolicyByTab.values()) {
          if (!pending.headersReceived) {
            pending.uncertain = true;
          }
        }
        try {
          const installed = await syncDnrRules({
            api: this.api,
            enrolledOrigins: this.grantedEnrolledOrigins,
            verifiedByOrigin: this.verifiedByOrigin,
          });
          this.dnrGeneration += 1;
          const generation = this.dnrGeneration;
          const nextInstalled = new Map<string, InstalledOriginPolicy>();
          for (const [origin, entry] of installed.byOrigin.entries()) {
            nextInstalled.set(origin, {
              generation,
              app: entry.app,
              channel: entry.channel,
              permittedSequences: entry.permittedSequences,
            });
          }
          this.installedDnrByOrigin = nextInstalled;
          this.dnrInstalledReady = true;
        } catch (err: unknown) {
          this.dnrSyncNeedsRetry = true;
          throw err;
        } finally {
          this.dnrSyncInFlight = false;
        }
      }
    })().finally(() => {
      this.dnrSyncPromise = null;
    });
    this.dnrSyncPromise = run;
    return run;
  }

  private async runInit(): Promise<void> {
    await this.loadEnrollment();

    if (this.staleUserOriginsPruned) {
      await this.withUserOriginsLock(async () => {
        if (this.staleUserOriginsPruned) {
          await saveUserOrigins(this.api, this.userOrigins);
          this.staleUserOriginsPruned = false;
        }
      });
    }

    // Install fail-closed LOCKDOWN_CSP rules BEFORE any network manifest fetches
    // so enrolled origins with host permission are protected immediately during startup.
    await this.syncEnforcementRules();

    await this.refreshAllOrigins();
    await this.syncContentScripts();
    await this.syncEnforcementRules();
    this.initCompleted = true;
  }

  /**
   * Serialized content-script registration so concurrent origin enrollments or
   * managed policy updates never overlap unregister/register calls or install
   * stale snapshots out of order.
   */
  private syncContentScripts(): Promise<void> {
    this.contentScriptSyncDirty = true;
    if (this.contentScriptSyncPromise !== null) {
      return this.contentScriptSyncPromise;
    }
    const run = (async () => {
      while (this.contentScriptSyncDirty) {
        this.contentScriptSyncDirty = false;
        const snapshot = new Map(this.grantedEnrolledOrigins);
        await syncEnrolledContentScripts(this.api, snapshot, this.isFirefox);
      }
    })().finally(() => {
      this.contentScriptSyncPromise = null;
    });
    this.contentScriptSyncPromise = run;
    return run;
  }

  private async propagateFloorAdvance(
    app: KyAppId,
    channel: ReleaseChannel,
    newFloor: number,
  ): Promise<boolean> {
    const key = floorKey(app, channel);
    const cached = this.cachedEnvelopes[key];
    if (cached !== undefined) {
      this.cachedEnvelopes[key] = cached.filter((env) => env.manifest.sequence >= newFloor);
    }

    let anyOriginChanged = false;
    const originsToClear: string[] = [];

    for (const enrolled of this.grantedEnrolledOrigins.values()) {
      if (enrolled.app !== app || enrolled.channel !== channel) {
        continue;
      }
      const existing = this.verifiedByOrigin.get(enrolled.origin) ?? [];
      const kept = existing.filter((v) => v.manifest.sequence >= newFloor);
      if (kept.length !== existing.length) {
        anyOriginChanged = true;
        this.dnrSyncNeedsRetry = true;
        originsToClear.push(enrolled.origin);
        this.verifiedByOrigin.set(enrolled.origin, kept);
        if (kept.length === 0) {
          const maxDropped = Math.max(...existing.map((v) => v.manifest.sequence));
          this.summaryByOrigin.set(enrolled.origin, {
            accepted: [],
            outdatedFloor: { sequence: maxDropped, effectiveFloor: newFloor },
          });
        } else {
          this.summaryByOrigin.set(enrolled.origin, { accepted: kept });
        }
      }
    }

    // Invalidate any already-open verified document verdicts below the new floor.
    const invalidatedTabs = this.verdicts.invalidateVerifiedBelowFloor(app, channel, newFloor);
    for (const item of invalidatedTabs) {
      await updateTabBadge(this.api, item.tabId, item.verdict);
    }

    if (originsToClear.length > 0) {
      await clearOriginServiceWorkersAndCache(this.api, originsToClear);
    }

    return anyOriginChanged || invalidatedTabs.length > 0;
  }

  private async refreshAllOrigins(): Promise<void> {
    const origins = [...this.grantedEnrolledOrigins.values()];
    for (const enrolled of origins) {
      await this.refreshOrigin(enrolled);
    }
    await saveFloors(this.api, this.floors, this.highestSeen);
    await saveCachedEnvelopes(this.api, this.cachedEnvelopes);
  }

  /**
   * Bounded, deduplicated per-origin manifest refresh.
   * Refreshes if forced, if the cooldown elapsed, or if the origin currently has
   * no accepted verified releases. Synchronizes DNR rules whenever the accepted
   * release set changes or a shared rollback floor advances.
   */
  async maybeRefreshOrigin(enrolled: EnrolledOrigin, force = false): Promise<boolean> {
    if (
      !this.grantedEnrolledOrigins.has(enrolled.origin) ||
      this.inFlightActivationByOrigin.has(enrolled.origin)
    ) {
      const currentEnrolled = this.enrolledOrigins.get(enrolled.origin);
      if (
        currentEnrolled === undefined ||
        currentEnrolled.app !== enrolled.app ||
        currentEnrolled.channel !== enrolled.channel
      ) {
        return false;
      }
      if (!this.grantedEnrolledOrigins.has(enrolled.origin)) {
        const permStatus = await this.checkHostPermissionStatus(enrolled.origin);
        if (permStatus !== "granted") {
          if (permStatus === "denied" && currentEnrolled.source === "user") {
            await this.handlePermissionsRemoved();
          }
          return false;
        }
      }
      const activated = await this.reconcileGrantedOrigins([enrolled.origin]);
      return activated.has(enrolled.origin);
    }
    const existingInFlight = this.inFlightRefreshByOrigin.get(enrolled.origin);
    if (existingInFlight !== undefined) {
      return existingInFlight;
    }

    const lastRefresh = this.lastRefreshByOrigin.get(enrolled.origin) ?? 0;
    const elapsed = this.nowMs() - lastRefresh;
    const hasAccepted = (this.verifiedByOrigin.get(enrolled.origin)?.length ?? 0) > 0;
    const cooldownMs = hasAccepted ? this.refreshIntervalMs : this.retryIntervalMs;
    if (!force && lastRefresh > 0 && elapsed < cooldownMs) {
      if (this.dnrSyncNeedsRetry) {
        await this.syncEnforcementRules();
      }
      return false;
    }

    const promise = (async () => {
      try {
        const changed = await this.refreshOrigin(enrolled);
        await saveFloors(this.api, this.floors, this.highestSeen);
        await saveCachedEnvelopes(this.api, this.cachedEnvelopes);
        if (changed || this.dnrSyncNeedsRetry) {
          await this.syncEnforcementRules();
        }
        return changed;
      } finally {
        this.inFlightRefreshByOrigin.delete(enrolled.origin);
      }
    })();

    this.inFlightRefreshByOrigin.set(enrolled.origin, promise);
    return promise;
  }

  private async refreshOrigin(enrolled: EnrolledOrigin): Promise<boolean> {
    const key = floorKey(enrolled.app, enrolled.channel);
    const startFloor = this.floors[key] ?? 0;
    const prevAccepted = this.verifiedByOrigin.get(enrolled.origin) ?? [];
    const prevSeqs = prevAccepted.map((v) => v.manifest.sequence).join(",");

    const result = await fetchAndVerifyReleasesForOrigin({
      enrolled,
      trustAnchors: this.trustAnchors,
      currentFloor: startFloor,
      currentHighestSeen: this.highestSeen[key] ?? 0,
      cachedEnvelopes: this.cachedEnvelopes[key] ?? [],
      feedBaseUrl: this.feedBaseUrl,
      fetchFn: this.fetchFn,
    });

    // Discard origin-scoped results if the origin was removed, lost host
    // permission, or was re-enrolled under a different app/channel while this
    // fetch was awaiting the network.
    const currentEnrolled = this.grantedEnrolledOrigins.get(enrolled.origin);
    if (
      currentEnrolled === undefined ||
      currentEnrolled.app !== enrolled.app ||
      currentEnrolled.channel !== enrolled.channel
    ) {
      return false;
    }

    this.lastRefreshByOrigin.set(enrolled.origin, this.nowMs());

    // Re-read the LIVE shared floor after awaiting network fetch so a stale
    // concurrent sibling refresh can NEVER lower the floor or restore retired
    // releases into verifiedByOrigin or cachedEnvelopes.
    const liveFloor = this.floors[key] ?? 0;
    const nextFloor = Math.max(liveFloor, result.updatedFloor);
    this.floors[key] = nextFloor;
    this.highestSeen[key] = Math.max(this.highestSeen[key] ?? 0, result.highestSeenSequence);

    // Refilter fetched releases & envelopes against the live monotonic floor.
    const keptAccepted = result.accepted.filter((v) => v.manifest.sequence >= nextFloor);
    const retiredDuringFetch = result.accepted.filter((v) => v.manifest.sequence < nextFloor);

    this.verifiedByOrigin.set(enrolled.origin, keptAccepted);
    if (prevSeqs !== keptAccepted.map((v) => v.manifest.sequence).join(",")) {
      // Mark enforcement synchronization pending as soon as accepted releases
      // mutate in memory, before floor propagation, cache clearing, or storage writes.
      this.dnrSyncNeedsRetry = true;
    }

    // Merge cached envelopes conservatively: union existing + new, strictly >= nextFloor.
    const mergedEnvelopes = new Map<number, SignedReleaseEnvelope>();
    for (const env of this.cachedEnvelopes[key] ?? []) {
      if (env.manifest.sequence >= nextFloor) {
        mergedEnvelopes.set(env.manifest.sequence, env);
      }
    }
    for (const env of result.acceptedEnvelopes) {
      if (env.manifest.sequence >= nextFloor) {
        mergedEnvelopes.set(env.manifest.sequence, env);
      }
    }
    this.cachedEnvelopes[key] = [...mergedEnvelopes.values()]
      .sort((a, b) => b.manifest.sequence - a.manifest.sequence)
      .slice(0, MAX_CACHED_ENVELOPES_PER_CHANNEL);

    const rollbackFailure = result.failures.find((f) => f.kind === "rollback-below-floor");
    const firstFailure = result.failures[0];
    const summary: {
      accepted: readonly VerifiedRelease[];
      outdatedFloor?: { readonly sequence: number; readonly effectiveFloor: number };
      lastFailure?: { readonly kind: MismatchKind; readonly reason: string };
    } = { accepted: keptAccepted };

    if (keptAccepted.length === 0 && retiredDuringFetch.length > 0) {
      const maxRetired = Math.max(...retiredDuringFetch.map((v) => v.manifest.sequence));
      summary.outdatedFloor = {
        sequence: maxRetired,
        effectiveFloor: nextFloor,
      };
    } else if (
      keptAccepted.length === 0 &&
      rollbackFailure !== undefined &&
      rollbackFailure.sequence !== undefined &&
      rollbackFailure.effectiveFloor !== undefined
    ) {
      summary.outdatedFloor = {
        sequence: rollbackFailure.sequence,
        effectiveFloor: Math.max(nextFloor, rollbackFailure.effectiveFloor),
      };
    } else if (keptAccepted.length === 0) {
      summary.lastFailure =
        firstFailure !== undefined
          ? { kind: firstFailure.kind as MismatchKind, reason: firstFailure.reason }
          : { kind: "missing-manifest", reason: "no-verified-release-available" };
    }

    this.summaryByOrigin.set(enrolled.origin, summary);

    // If the shared (app, channel) rollback floor rose above liveFloor, invalidate
    // obsolete releases, summaries, cached envelopes, and open verdicts on ALL
    // origins sharing that app and channel.
    let siblingInvalidated = false;
    if (nextFloor > liveFloor) {
      siblingInvalidated = await this.propagateFloorAdvance(
        enrolled.app,
        enrolled.channel,
        nextFloor,
      );
    }

    // Spec §3: clear service workers and HTTP cache whenever the accepted release set changes.
    const nextSeqs = (this.verifiedByOrigin.get(enrolled.origin) ?? [])
      .map((v) => v.manifest.sequence)
      .join(",");
    const changed = prevSeqs !== nextSeqs;
    if (changed || siblingInvalidated) {
      // Mark enforcement synchronization pending before any cache or storage
      // writes so a rejected write cannot lose a required DNR rule update.
      this.dnrSyncNeedsRetry = true;
    }
    if (changed) {
      await clearOriginServiceWorkersAndCache(this.api, [enrolled.origin]);
    }
    return changed || siblingInvalidated;
  }

  private nextDocId(tabId: number, documentId?: string): string {
    if (documentId !== undefined && documentId.length > 0) {
      return documentId;
    }
    this.navCounter += 1;
    return `nav-${tabId}-${this.navCounter}`;
  }

  private recordClearedTabDoc(tabId: number): void {
    const prevDocId = this.verdicts.getActiveDocumentId(tabId);
    if (prevDocId !== null) {
      this.clearedDocIds.add(prevDocId);
      if (this.clearedDocIds.size > 512) {
        const first = this.clearedDocIds.values().next().value;
        if (first !== undefined) {
          this.clearedDocIds.delete(first);
        }
      }
    }
  }

  private async recordMismatch(params: {
    readonly tabId: number;
    readonly documentId: string;
    readonly origin: string;
    readonly kind: MismatchKind;
    readonly resources: readonly MismatchResource[];
    readonly reason: string;
    readonly allowEarlyBeforeCommit?: boolean;
  }): Promise<LocalMismatchRecord> {
    const priorVerdict = this.verdicts.getVerdict({
      tabId: params.tabId,
      documentId: params.documentId,
    });
    const priorVerified =
      priorVerdict?.kind === "verified" && priorVerdict.origin === params.origin
        ? priorVerdict
        : null;
    const priorMismatchRecord =
      priorVerdict?.kind === "mismatch" && priorVerdict.origin === params.origin
        ? this.mismatchRecords.find((r) => r.id === priorVerdict.recordId) ?? null
        : null;

    const enrolled = this.enrolledOrigins.get(params.origin);
    const app = priorVerified?.app ?? priorMismatchRecord?.app ?? enrolled?.app ?? "kydrive-web";
    const channel =
      priorVerified?.channel ?? priorMismatchRecord?.channel ?? enrolled?.channel ?? "stable";
    const accepted = (this.verifiedByOrigin.get(params.origin) ?? []).filter(
      (r) => r.manifest.app === app && r.manifest.channel === channel,
    );
    const primaryRelease = accepted[0];
    const releaseVersion =
      priorVerified?.version ??
      priorMismatchRecord?.releaseVersion ??
      primaryRelease?.manifest.version ??
      null;
    const sequence =
      priorVerified?.sequence ??
      priorMismatchRecord?.sequence ??
      primaryRelease?.manifest.sequence ??
      null;
    const officialKyRelease =
      priorVerified?.officialKyRelease ??
      priorMismatchRecord?.officialKyRelease ??
      primaryRelease?.officialKyRelease ??
      false;

    const recordId = generateReportId();
    const fk = floorKey(app, channel);
    const highestSeq = this.highestSeen[fk] ?? null;
    const baseRecord: LocalMismatchRecord = {
      id: recordId,
      origin: params.origin,
      app,
      channel,
      releaseVersion,
      sequence,
      kind: params.kind,
      resources: params.resources.map((r) => {
        const clean: { path: string; expected?: string; observed?: string } = {
          path: sanitizeResourcePath(r.path),
        };
        if (r.expected !== undefined) {
          clean.expected = r.expected;
        }
        if (r.observed !== undefined) {
          clean.observed = r.observed;
        }
        return clean;
      }),
      detail: params.reason,
      officialKyRelease,
      createdAt: new Date(this.nowMs()).toISOString(),
      enterpriseSent: false,
      zentriStatus: "not-offered",
    };

    const eligibility = isEligibleForZentriReport({
      record: baseRecord,
      managedConfig: this.managedConfig,
      highestSeenSequence: highestSeq,
    });
    const initialZentriStatus: LocalMismatchRecord["zentriStatus"] = !eligibility.eligible
      ? "not-offered"
      : this.zentriPreference === "never"
        ? "declined"
        : "pending-ask";

    const initialRecord: LocalMismatchRecord = {
      ...baseRecord,
      zentriStatus: initialZentriStatus,
    };

    const verdict: DocumentVerdictState = {
      kind: "mismatch",
      origin: params.origin,
      app,
      channel,
      mismatchKind: params.kind,
      recordId,
      reason: params.reason,
    };
    const activeDocId = this.verdicts.getActiveDocumentId(params.tabId);
    const isEarlyBeforeCommit =
      params.allowEarlyBeforeCommit === true &&
      activeDocId === null &&
      !this.clearedDocIds.has(params.documentId);
    const isStaleDoc = activeDocId !== params.documentId && !isEarlyBeforeCommit;
    this.disconnectPortsForTab(params.tabId, params.documentId);
    if (!isStaleDoc) {
      this.verdicts.setVerdict({ tabId: params.tabId, documentId: params.documentId }, verdict);
    }

    // Persist the initial record BEFORE showing the notification so clicking
    // the notification during slow network delivery always opens this record.
    const willAutoSendZentri = eligibility.eligible && this.zentriPreference === "always";
    if (this.managedConfig.report_endpoint !== null) {
      this.enterpriseDeliveryInFlight.add(recordId);
    }
    if (willAutoSendZentri) {
      this.zentriAutoPending.add(recordId);
    }

    let enterpriseSent: boolean;
    let autoZentriStatus: LocalMismatchRecord["zentriStatus"] | null = null;
    try {
      const nextRecords = [initialRecord, ...this.mismatchRecords].slice(0, 100);
      if (this.mismatchRecords.length >= 100) {
        const retainedIds = new Set(nextRecords.map((r) => r.id));
        for (const id of this.zentriDispatchState.keys()) {
          if (!retainedIds.has(id)) {
            this.zentriDispatchState.delete(id);
          }
        }
      }
      this.mismatchRecords = nextRecords;
      await this.persistMismatchRecords();
      const activeDocAfterSave = this.verdicts.getActiveDocumentId(params.tabId);
      if (!isStaleDoc && activeDocAfterSave === params.documentId) {
        await updateTabBadge(this.api, params.tabId, verdict);
      }
      await showMismatchNotification(this.api, recordId, params.origin, params.kind);

      // 1. Enterprise admin endpoint (automatic when managed report_endpoint is set).
      try {
        enterpriseSent = await sendEnterpriseReport({
          record: initialRecord,
          managedConfig: this.managedConfig,
          fetchFn: this.fetchFn,
        });
        if (enterpriseSent) {
          const idxAfterEnt = this.mismatchRecords.findIndex((r) => r.id === recordId);
          const liveAfterEnt = idxAfterEnt >= 0 ? this.mismatchRecords[idxAfterEnt] : undefined;
          if (idxAfterEnt >= 0 && liveAfterEnt !== undefined) {
            this.mismatchRecords[idxAfterEnt] = {
              ...liveAfterEnt,
              enterpriseSent: true,
            };
            await this.persistMismatchRecords();
          }
        }
      } finally {
        this.enterpriseDeliveryInFlight.delete(recordId);
      }

      // 2. Opt-in Krotri automatic send ONLY if eligible, preference is "always",
      //    AND the live record was not declined or already dispatched while
      //    Enterprise delivery (or an earlier queued send) was in flight.
      //    Serialized through zentriSendQueue so concurrent sends never race on
      //    zentriRateHistory or bypass per-origin-release / daily rate limits.
      if (eligibility.eligible && this.zentriPreference === "always") {
        autoZentriStatus = await this.enqueueZentriSend(async () => {
          const liveBeforeAuto = this.mismatchRecords.find((r) => r.id === recordId);
          const dispatchState = this.zentriDispatchState.get(recordId);
          if (
            this.zentriPreference !== "always" ||
            liveBeforeAuto === undefined ||
            liveBeforeAuto.zentriStatus !== "pending-ask" ||
            dispatchState !== undefined
          ) {
            return null;
          }
          this.zentriDispatchState.set(recordId, "sending");
          let outcome: Awaited<ReturnType<typeof sendOptInZentriReport>>;
          try {
            outcome = await sendOptInZentriReport({
              record: initialRecord,
              managedConfig: this.managedConfig,
              highestSeenSequence: highestSeq,
              rateHistory: this.zentriRateHistory,
              pins: this.reportPins,
              kyverifyVersion: this.api.runtime.getManifest().version,
              browserName: this.browserInfo.name,
              browserVersion: this.browserInfo.majorVersion,
              nowMs: this.nowMs(),
              spkiPinBroken: this.firefoxSpkiBroken,
              fetchFn: this.fetchFn,
            });
          } catch {
            this.zentriDispatchState.delete(recordId);
            return "failed" as const;
          }
          if (outcome.status === "sent") {
            this.zentriDispatchState.set(recordId, "sent");
            this.zentriRateHistory = [...outcome.updatedHistory];
            try {
              await saveZentriRateHistory(this.api, this.zentriRateHistory);
            } catch {
              // Keep in-memory history and preserve the confirmed "sent" outcome.
            }
            return "sent" as const;
          }
          if (outcome.status === "rate-limited") {
            this.zentriDispatchState.delete(recordId);
            this.zentriRateHistory = [...outcome.updatedHistory];
            try {
              await saveZentriRateHistory(this.api, this.zentriRateHistory);
            } catch {
              // Keep in-memory history and preserve the "rate-limited" outcome.
            }
            return "rate-limited" as const;
          }
          if (outcome.status === "failed") {
            this.zentriDispatchState.delete(recordId);
            return "failed" as const;
          }
          this.zentriDispatchState.delete(recordId);
          return "not-offered" as const;
        });
      }
    } finally {
      this.enterpriseDeliveryInFlight.delete(recordId);
      this.zentriAutoPending.delete(recordId);
    }

    // Merge delivery outcomes into the LIVE record so any user send/decline
    // choice recorded while Enterprise delivery was in flight is preserved.
    const currentIdx = this.mismatchRecords.findIndex((r) => r.id === recordId);
    const liveRecord = currentIdx >= 0 ? this.mismatchRecords[currentIdx] : undefined;
    const baseForMerge = liveRecord ?? initialRecord;
    const finalRecord: LocalMismatchRecord = {
      ...baseForMerge,
      enterpriseSent: baseForMerge.enterpriseSent || enterpriseSent,
      zentriStatus:
        autoZentriStatus !== null && baseForMerge.zentriStatus === initialZentriStatus
          ? autoZentriStatus
          : baseForMerge.zentriStatus,
    };
    if (currentIdx >= 0) {
      this.mismatchRecords[currentIdx] = finalRecord;
      await this.persistMismatchRecords();
    }
    return finalRecord;
  }

  /**
   * On Firefox a document's verdict is keyed by the ID of the main-frame request that
   * loaded it (firefox-filter.ts), not by the ID newer Firefox versions put on content
   * script senders. So a Firefox sender is bound to the tab's active document instead.
   */
  private ownDocumentIds<T extends { readonly documentId?: string }>(details: T): T {
    if (!this.isFirefox || details.documentId === undefined) {
      return details;
    }
    const { documentId: _browserDocumentId, ...rest } = details;
    return rest as T;
  }

  private buildSenderContext(sender: ExtensionMessageSender): SenderContext {
    const senderOrigin =
      sender.origin ??
      (sender.url !== undefined ? extractHttpsOrigin(sender.url) ?? undefined : undefined);
    return {
      extensionId: this.api.runtime.id,
      senderId: sender.id,
      senderOrigin,
      frameId: sender.frameId,
      tabId: sender.tab?.id,
      documentId: this.ownDocumentIds(sender).documentId,
      requireDocumentId: !this.isFirefox,
    };
  }

  /** The tab's origin while its top document is a verified KyDrive release on a granted origin. */
  private verifiedKyDriveOrigin(tabId: number): string | null {
    const v = this.verdicts.getActiveTabVerdict(tabId);
    if (v?.kind !== "verified" || v.app !== "kydrive-web" || !this.grantedEnrolledOrigins.has(v.origin)) return null;
    return v.origin;
  }

  private isPrivilegedExtensionUiSender(sender: ExtensionMessageSender): boolean {
    if (sender.id !== this.api.runtime.id) {
      return false;
    }
    const uiPrefix = this.api.runtime.getURL("ui/");
    return typeof sender.url === "string" && sender.url.startsWith(uiPrefix);
  }

  private async invalidateUnmatchedEnrollmentVerdicts(): Promise<void> {
    const affectedTabs = this.verdicts.invalidateUnmatchedEnrollments(this.enrolledOrigins);
    for (const tabId of affectedTabs) {
      this.pendingMainFramePolicyByTab.delete(tabId);
      this.inFlightFirefoxMainFrameByTab.delete(tabId);
      this.pendingFirefoxCommitByTab.delete(tabId);
      this.firefoxUsedSequencesByTab.delete(tabId);
      this.mainFrameCommitSeqByTab.delete(tabId);
      this.supersededChromeNavsByTab.delete(tabId);
      this.supersededFirefoxNavsByTab.delete(tabId);
      await updateTabBadge(this.api, tabId, null);
    }
  }

  private buildVerifiedPageStatus(
    verdict: Extract<DocumentVerdictState, { readonly kind: "verified" }>,
  ): VerifiedPageStatus {
    return {
      verified: true,
      browser: this.browserInfo.name,
      app: verdict.app,
      version: verdict.version,
      channel: verdict.channel,
      sequence: verdict.sequence,
      commit: verdict.commit,
      noticeCopy: getVerifiedNoticeCopy(this.browserInfo.name),
      chromeHtmlCssLimit: this.browserInfo.name !== "firefox",
    };
  }

  /**
   * Handle browser host-permission revocation (permissions.onRemoved or live
   * check failure): immediately disconnect verified page ports, mark open tabs
   * as "permission-missing" (never "verified"), remove revoked user-enrolled
   * origins, and remove their DNR rules and content-script registrations.
   */
  async handlePermissionsRemoved(): Promise<void> {
    await this.init();
    const ungrantedOrigins = new Set<string>();
    const recoveredOrigins: string[] = [];
    let userOriginsChanged = false;

    await this.withUserOriginsLock(async () => {
      const candidates = new Set<string>([
        ...this.enrolledOrigins.keys(),
        ...this.grantedEnrolledOrigins.keys(),
        ...this.verdicts.getTrackedOrigins(),
      ]);

      const checks = await Promise.all(
        [...candidates].map(async (origin) => ({
          origin,
          status: await this.checkHostPermissionStatus(origin),
        })),
      );

      const confirmedRevokedUserOrigins = new Set<string>();
      for (const { origin, status } of checks) {
        if (status !== "granted") {
          const wasGranted = this.grantedEnrolledOrigins.has(origin);
          const wasUser = this.userOrigins.some((o) => o.origin === origin);
          const tracked = this.verdicts.getTrackedOrigins().has(origin);
          if (status === "denied" && wasUser) {
            confirmedRevokedUserOrigins.add(origin);
          }
          if (wasGranted || tracked || (status === "denied" && wasUser)) {
            ungrantedOrigins.add(origin);
          }
        } else if (
          this.enrolledOrigins.has(origin) &&
          !this.grantedEnrolledOrigins.has(origin)
        ) {
          recoveredOrigins.push(origin);
        }
      }

      if (ungrantedOrigins.size === 0 && confirmedRevokedUserOrigins.size === 0) {
        return;
      }

      // Immediately revoke runtime enforcement state and open ports BEFORE any
      // storage persistence so a storage error can never leave a revoked origin
      // authorized or verified.
      for (const origin of ungrantedOrigins) {
        this.disconnectPortsForOrigin(origin);
        this.clearOriginRuntimeState(origin);
        this.grantedEnrolledOrigins.delete(origin);
      }

      if (confirmedRevokedUserOrigins.size > 0) {
        const nextUserOrigins = this.userOrigins.filter(
          (o) => !confirmedRevokedUserOrigins.has(o.origin),
        );
        if (nextUserOrigins.length !== this.userOrigins.length) {
          userOriginsChanged = true;
          this.userOrigins = nextUserOrigins;
          this.enrolledOrigins = resolveEnrolledOrigins(
            this.managedConfig.origins,
            this.userOrigins,
          );
          try {
            await saveUserOrigins(this.api, nextUserOrigins);
          } catch {
            // Keep in-memory revocation authoritative even if storage persistence fails.
          }
        }
      }

      const nextGranted = new Map<string, EnrolledOrigin>();
      for (const { origin, status } of checks) {
        if (status === "granted" && this.grantedEnrolledOrigins.has(origin)) {
          const enrolled = this.enrolledOrigins.get(origin);
          if (enrolled !== undefined) {
            nextGranted.set(origin, enrolled);
          }
        }
      }
      this.grantedEnrolledOrigins = nextGranted;
    });

    if (ungrantedOrigins.size > 0 || userOriginsChanged) {
      const updatedTabs = this.verdicts.markPermissionMissingForOrigins(
        ungrantedOrigins,
        "host-permission-revoked",
      );
      for (const item of updatedTabs) {
        await updateTabBadge(this.api, item.tabId, item.verdict);
      }

      await this.syncContentScripts();
      await this.syncEnforcementRules();
    }

    if (recoveredOrigins.length > 0) {
      try {
        await this.reconcileGrantedOrigins(recoveredOrigins);
      } catch {
        // Leave unactivated origins fail-closed for the next permission check.
      }
    }
  }

  /**
   * Reconcile enrolled origins whose live host-permission check is confirmed
   * "granted" into `grantedEnrolledOrigins` and run the full activation flow
   * (reset permission-missing tab state, clear SW/cache, install fail-closed
   * LOCKDOWN_CSP, refresh manifests, register content scripts, install verified
   * DNR rules). Deduplicates concurrent activations per origin and never enables
   * an origin while its permission check is denied or throwing.
   */
  private async reconcileGrantedOrigins(
    candidateOrigins?: Iterable<string>,
  ): Promise<Set<string>> {
    const requested =
      candidateOrigins !== undefined
        ? [...new Set(candidateOrigins)]
        : [...this.enrolledOrigins.keys()];
    if (requested.length === 0) {
      return new Set<string>();
    }

    const activated = new Set<string>();
    const toWait: Array<{ readonly origin: string; readonly promise: Promise<boolean> }> = [];
    const toCheck: string[] = [];

    for (const origin of requested) {
      const existing = this.inFlightActivationByOrigin.get(origin);
      if (existing !== undefined) {
        toWait.push({ origin, promise: existing });
      } else if (
        this.enrolledOrigins.has(origin) &&
        !this.grantedEnrolledOrigins.has(origin)
      ) {
        toCheck.push(origin);
      }
    }

    const newlyGranted: Array<{
      readonly enrolled: EnrolledOrigin;
      readonly promise: Promise<boolean>;
    }> = [];
    let releaseActivation!: () => void;
    const activationDone = new Promise<void>((resolve) => {
      releaseActivation = resolve;
    });
    let activationSucceeded = false;

    if (toCheck.length > 0) {
      await this.withUserOriginsLock(async () => {
        for (const origin of toCheck) {
          const existing = this.inFlightActivationByOrigin.get(origin);
          if (existing !== undefined) {
            toWait.push({ origin, promise: existing });
            continue;
          }
          const enrolled = this.enrolledOrigins.get(origin);
          if (enrolled === undefined || this.grantedEnrolledOrigins.has(origin)) {
            continue;
          }
          if ((await this.checkHostPermissionStatus(origin)) === "granted") {
            this.grantedEnrolledOrigins.set(origin, enrolled);
            const originPromise = activationDone.then(
              () => activationSucceeded && this.grantedEnrolledOrigins.get(origin) === enrolled,
            );
            this.inFlightActivationByOrigin.set(origin, originPromise);
            newlyGranted.push({ enrolled, promise: originPromise });
          }
        }
      });
    }

    if (newlyGranted.length > 0) {
      try {
        const stillActive = newlyGranted
          .map((item) => item.enrolled)
          .filter((e) => this.grantedEnrolledOrigins.get(e.origin) === e);
        if (stillActive.length > 0) {
          await clearOriginServiceWorkersAndCache(
            this.api,
            stillActive.map((e) => e.origin),
          );
          await this.syncEnforcementRules();

          let anyRefreshed = false;
          for (const enrolled of stillActive) {
            if (this.grantedEnrolledOrigins.get(enrolled.origin) !== enrolled) {
              continue;
            }
            await this.refreshOrigin(enrolled);
            anyRefreshed = true;
          }
          if (anyRefreshed) {
            await saveFloors(this.api, this.floors, this.highestSeen);
            await saveCachedEnvelopes(this.api, this.cachedEnvelopes);
          }
          await this.syncContentScripts();
          await this.syncEnforcementRules();

          const confirmedActive = new Set(
            stillActive
              .filter((e) => this.grantedEnrolledOrigins.get(e.origin) === e)
              .map((e) => e.origin),
          );
          if (confirmedActive.size > 0) {
            const resetTabs = this.verdicts.resetPermissionMissingForOrigins(confirmedActive);
            for (const item of resetTabs) {
              if (this.verdicts.getActiveTabVerdict(item.tabId) === item.verdict) {
                await updateTabBadge(this.api, item.tabId, item.verdict);
              }
            }
          }
        }
        activationSucceeded = true;
        for (const item of newlyGranted) {
          if (this.grantedEnrolledOrigins.get(item.enrolled.origin) === item.enrolled) {
            activated.add(item.enrolled.origin);
          }
        }
      } catch (err: unknown) {
        // Roll back any newly added origin whose activation did not complete so
        // enforcement stays fail-closed and a later check cleanly retries activation.
        let rolledBack = false;
        await this.withUserOriginsLock(async () => {
          for (const item of newlyGranted) {
            if (this.grantedEnrolledOrigins.get(item.enrolled.origin) === item.enrolled) {
              this.grantedEnrolledOrigins.delete(item.enrolled.origin);
              this.clearOriginRuntimeState(item.enrolled.origin);
              rolledBack = true;
            }
          }
        });
        if (rolledBack) {
          try {
            await this.syncContentScripts();
          } catch {
            // Best-effort cleanup after activation failure.
          }
          try {
            await this.syncEnforcementRules();
          } catch {
            // dnrSyncNeedsRetry remains true for subsequent retries.
          }
        }
        throw err;
      } finally {
        for (const item of newlyGranted) {
          if (this.inFlightActivationByOrigin.get(item.enrolled.origin) === item.promise) {
            this.inFlightActivationByOrigin.delete(item.enrolled.origin);
          }
        }
        releaseActivation();
      }
    }

    for (const item of toWait) {
      if (await item.promise) {
        activated.add(item.origin);
      }
    }

    return activated;
  }

  /**
   * Handle newly granted host permissions (permissions.onAdded or explicit UI
   * recheck after user-gesture permissions.request): activate enforcement for
   * any enrolled origin that now holds host permission, clear SW/cache, install
   * fail-closed LOCKDOWN_CSP, refresh manifests, and register content scripts.
   */
  async handlePermissionsAdded(): Promise<void> {
    await this.init();
    await this.reconcileGrantedOrigins();
  }

  registerListeners(): void {
    this.api.runtime.onInstalled.addListener(() => {
      void this.init();
    });
    this.api.runtime.onStartup.addListener(() => {
      void this.init();
    });

    this.api.permissions?.onRemoved?.addListener(() => {
      void this.handlePermissionsRemoved();
    });
    this.api.permissions?.onAdded?.addListener(() => {
      void this.handlePermissionsAdded();
    });

    this.api.tabs.onRemoved.addListener((tabId) => {
      this.recordClearedTabDoc(tabId);
      this.disconnectPortsForTab(tabId);
      this.verdicts.clearTab(tabId);
      this.verbLimiter.clearTab(tabId);
      this.kydriveLink.tabClosed(tabId);
      this.pendingMainFramePolicyByTab.delete(tabId);
      this.inFlightFirefoxMainFrameByTab.delete(tabId);
      this.pendingFirefoxCommitByTab.delete(tabId);
      this.firefoxUsedSequencesByTab.delete(tabId);
      this.mainFrameCommitSeqByTab.delete(tabId);
      this.supersededChromeNavsByTab.delete(tabId);
      this.supersededFirefoxNavsByTab.delete(tabId);
    });

    // Live managed policy reload when Enterprise policy updates.
    this.api.storage.onChanged.addListener((_changes, areaName) => {
      if (areaName === "managed") {
        void (async () => {
          await this.init();
          await this.withUserOriginsLock(async () => {
            this.managedConfig = await loadManagedConfig(this.api);
            this.enrolledOrigins = resolveEnrolledOrigins(
              this.managedConfig.origins,
              this.userOrigins,
            );
            this.grantedEnrolledOrigins = await this.computeGrantedEnrolledOrigins(
              this.enrolledOrigins,
            );
          });
          await this.invalidateUnmatchedEnrollmentVerdicts();
          for (const origin of [...this.activePortsByOrigin.keys()]) {
            if (!this.grantedEnrolledOrigins.has(origin)) {
              this.disconnectPortsForOrigin(origin);
            }
          }
          for (const origin of [...this.verifiedByOrigin.keys()]) {
            const enrolled = this.grantedEnrolledOrigins.get(origin);
            const current = this.verifiedByOrigin.get(origin) ?? [];
            const channelMismatch =
              enrolled === undefined ||
              current.some(
                (v) => v.manifest.app !== enrolled.app || v.manifest.channel !== enrolled.channel,
              );
            if (channelMismatch) {
              this.clearOriginRuntimeState(origin);
            }
          }
          const grantedManaged = new Set(this.grantedEnrolledOrigins.keys());
          if (grantedManaged.size > 0) {
            const resetTabs = this.verdicts.resetPermissionMissingForOrigins(grantedManaged);
            for (const item of resetTabs) {
              if (this.verdicts.getActiveTabVerdict(item.tabId) === item.verdict) {
                await updateTabBadge(this.api, item.tabId, item.verdict);
              }
            }
          }
          const ungrantedManaged = new Set<string>();
          for (const enrolled of this.enrolledOrigins.values()) {
            if (!this.grantedEnrolledOrigins.has(enrolled.origin)) {
              ungrantedManaged.add(enrolled.origin);
            }
          }
          if (ungrantedManaged.size > 0) {
            const updatedTabs = this.verdicts.markPermissionMissingForOrigins(
              ungrantedManaged,
              "host-permission-not-granted",
            );
            for (const item of updatedTabs) {
              await updateTabBadge(this.api, item.tabId, item.verdict);
            }
          }
          await this.syncEnforcementRules();
          await this.refreshAllOrigins();
          await this.syncContentScripts();
          await this.syncEnforcementRules();
        })();
      }
    });

    // Clicking a mismatch notification opens Krotri Verify's mismatch page.
    this.api.notifications?.onClicked.addListener((notificationId) => {
      if (!notificationId.startsWith(MISMATCH_NOTIFICATION_PREFIX)) {
        return;
      }
      const recordId = notificationId.slice(MISMATCH_NOTIFICATION_PREFIX.length);
      const url = this.api.runtime.getURL(`ui/mismatch.html?id=${encodeURIComponent(recordId)}`);
      void this.api.tabs.create({ url });
    });

    // Per-document navigation reset and failure cleanup.
    this.api.webNavigation?.onCommitted.addListener((details) => {
      if (details.frameId !== 0) {
        return;
      }
      void this.handleMainFrameCommit(details);
    });
    this.api.webNavigation?.onErrorOccurred?.addListener((details) => {
      if (details.frameId !== 0) {
        return;
      }
      void this.handleMainFrameError(details);
    });

    // Install Firefox response body verifier OR Chrome/Edge webRequest observer.
    const firefoxInstalled = installFirefoxVerifiers({
      api: this.api,
      isEnrollmentReady: () => this.enrollmentLoaded,
      waitForEnrollment: () => this.loadEnrollment(),
      isInitReady: () => this.initCompleted,
      waitForInit: () => this.init(),
      hasPendingRefresh: (origin) => this.inFlightRefreshByOrigin.has(origin),
      waitForPendingRefresh: async (origin) => {
        const pending = this.inFlightRefreshByOrigin.get(origin);
        if (pending !== undefined) {
          try {
            await pending;
          } catch {
            // Refresh errors fall through to existing verified releases or LOCKDOWN_CSP.
          }
        }
      },
      getEnrolledOrigin: (origin) => this.grantedEnrolledOrigins.get(origin),
      getVerifiedReleases: (origin) => this.verifiedByOrigin.get(origin) ?? [],
      getActiveDocumentId: (tabId) =>
        this.verdicts.getActiveDocumentId(tabId) ?? this.nextDocId(tabId),
      onMainFrameRequestStart: (info) => {
        const enrolled = this.grantedEnrolledOrigins.get(info.origin);
        if (enrolled === undefined) {
          return;
        }
        // Track the in-flight filter's bound docId and reset per-document
        // verified release sequences so onCommitted arriving before filter.onstop
        // preserves this exact documentId instead of replacing it.
        this.inFlightFirefoxMainFrameByTab.set(info.tabId, {
          documentId: info.documentId,
          origin: info.origin,
          app: enrolled.app,
          channel: enrolled.channel,
        });
        const prevPending = this.pendingFirefoxCommitByTab.get(info.tabId);
        if (
          prevPending !== undefined &&
          !prevPending.committed &&
          prevPending.documentId !== info.documentId
        ) {
          const list = this.supersededFirefoxNavsByTab.get(info.tabId) ?? [];
          list.push({ url: prevPending.url, documentId: prevPending.documentId });
          if (list.length > 8) {
            list.shift();
          }
          this.supersededFirefoxNavsByTab.set(info.tabId, list);
        }
        this.pendingFirefoxCommitByTab.set(info.tabId, {
          documentId: info.documentId,
          origin: info.origin,
          url: info.url,
          app: enrolled.app,
          channel: enrolled.channel,
          committed: false,
          pendingVerified: null,
        });
        this.firefoxUsedSequencesByTab.set(info.tabId, {
          documentId: info.documentId,
          sequences: new Set<number>(),
        });
        // Reset previous navigation verdict immediately under the filter's bound docId.
        this.verdicts.resetForNavigation(
          { tabId: info.tabId, documentId: info.documentId },
          info.origin,
          enrolled.app,
          enrolled.channel,
        );
        void updateTabBadge(this.api, info.tabId, null);
        // Kick off a bounded background refresh if the manifest TTL expired.
        void this.maybeRefreshOrigin(enrolled);
      },
      onMainFrameRequestError: (info) => {
        const current = this.inFlightFirefoxMainFrameByTab.get(info.tabId);
        if (current?.documentId === info.documentId) {
          this.inFlightFirefoxMainFrameByTab.delete(info.tabId);
        }
        const pendingCommit = this.pendingFirefoxCommitByTab.get(info.tabId);
        if (pendingCommit?.documentId === info.documentId && !pendingCommit.committed) {
          this.pendingFirefoxCommitByTab.delete(info.tabId);
          this.firefoxUsedSequencesByTab.delete(info.tabId);
        }
      },
      onMismatch: (info) => {
        const current = this.inFlightFirefoxMainFrameByTab.get(info.tabId);
        if (current?.documentId === info.documentId) {
          this.inFlightFirefoxMainFrameByTab.delete(info.tabId);
        }
        const pendingCommit = this.pendingFirefoxCommitByTab.get(info.tabId);
        if (pendingCommit?.documentId === info.documentId) {
          pendingCommit.pendingVerified = null;
        }
        const res: { path: string; expected?: string; observed?: string } = {
          path: info.path,
        };
        if (info.expectedHash !== undefined) {
          res.expected = info.expectedHash;
        }
        if (info.observedHash !== undefined) {
          res.observed = info.observedHash;
        }
        void this.recordMismatch({
          tabId: info.tabId,
          documentId: info.documentId,
          origin: info.origin,
          kind: info.kind,
          resources: [res],
          reason: info.reason,
        });
      },
      onMainFrameVerified: (info) => {
        const currentInFlight = this.inFlightFirefoxMainFrameByTab.get(info.tabId);
        if (currentInFlight?.documentId === info.documentId) {
          this.inFlightFirefoxMainFrameByTab.delete(info.tabId);
        }
        if (this.verdicts.getActiveDocumentId(info.tabId) !== info.documentId) {
          return;
        }
        const existing = this.verdicts.getVerdict({
          tabId: info.tabId,
          documentId: info.documentId,
        });
        if (existing?.kind === "mismatch") {
          return;
        }
        const pendingCommit = this.pendingFirefoxCommitByTab.get(info.tabId);
        if (
          pendingCommit === undefined ||
          pendingCommit.documentId !== info.documentId ||
          pendingCommit.origin !== info.origin ||
          pendingCommit.app !== info.matchedRelease.manifest.app ||
          pendingCommit.channel !== info.matchedRelease.manifest.channel
        ) {
          return;
        }
        // Record HTML sequence alongside any already-verified subresource sequences
        // for this document.
        const usedTracker = this.firefoxUsedSequencesByTab.get(info.tabId);
        const seqSet =
          usedTracker?.documentId === info.documentId ? usedTracker.sequences : new Set<number>();
        seqSet.add(info.matchedRelease.manifest.sequence);
        this.firefoxUsedSequencesByTab.set(info.tabId, {
          documentId: info.documentId,
          sequences: seqSet,
        });

        // Hold body verification pending until webNavigation.onCommitted confirms
        // the navigation committed (e.g. a signed HTML download must never mark the
        // previously displayed document verified).
        if (!pendingCommit.committed) {
          pendingCommit.pendingVerified = info.matchedRelease;
          return;
        }
        void this.publishFirefoxVerified(
          info.tabId,
          info.documentId,
          info.origin,
          info.matchedRelease,
        );
      },
      onSubresourceVerified: (info) => {
        if (this.verdicts.getActiveDocumentId(info.tabId) !== info.documentId) {
          return;
        }
        const usedTracker = this.firefoxUsedSequencesByTab.get(info.tabId);
        const seqSet =
          usedTracker?.documentId === info.documentId ? usedTracker.sequences : new Set<number>();
        const seq = info.matchedRelease.manifest.sequence;
        seqSet.add(seq);
        this.firefoxUsedSequencesByTab.set(info.tabId, {
          documentId: info.documentId,
          sequences: seqSet,
        });

        const existing = this.verdicts.getVerdict({
          tabId: info.tabId,
          documentId: info.documentId,
        });
        if (existing?.kind !== "verified" || existing.origin !== info.origin) {
          return;
        }
        const currentEnrolled = this.grantedEnrolledOrigins.get(info.origin);
        if (
          currentEnrolled === undefined ||
          currentEnrolled.app !== existing.app ||
          currentEnrolled.channel !== existing.channel ||
          info.matchedRelease.manifest.app !== existing.app ||
          info.matchedRelease.manifest.channel !== existing.channel
        ) {
          return;
        }
        const fk = floorKey(existing.app, existing.channel);
        const liveFloor = this.floors[fk] ?? 0;
        const liveAccepted = (this.verifiedByOrigin.get(info.origin) ?? []).filter(
          (r) => r.manifest.app === existing.app && r.manifest.channel === existing.channel,
        );
        const liveAcceptedSeqs = new Set(liveAccepted.map((r) => r.manifest.sequence));
        if (seq < liveFloor || !liveAcceptedSeqs.has(seq)) {
          const outdated: DocumentVerdictState = {
            kind: "outdated-release",
            origin: existing.origin,
            app: existing.app,
            channel: existing.channel,
            sequence: seq,
            effectiveFloor: liveFloor,
            reason: `resource release sequence ${seq} is below floor ${liveFloor}`,
          };
          this.verdicts.setVerdict({ tabId: info.tabId, documentId: info.documentId }, outdated);
          void updateTabBadge(this.api, info.tabId, outdated);
          return;
        }
        if (!existing.permittedSequences.includes(seq)) {
          const updated: DocumentVerdictState = {
            ...existing,
            permittedSequences: [...existing.permittedSequences, seq].sort((a, b) => b - a),
          };
          this.verdicts.setVerdict({ tabId: info.tabId, documentId: info.documentId }, updated);
        }
      },
      reportEndpointUrl: this.reportPins.endpointUrl,
      reportSpkiPins: this.reportPins.spkiSha256Pins,
      onReportSpkiMismatch: () => {
        this.firefoxSpkiBroken = true;
      },
    });

    if (!firefoxInstalled && this.api.webRequest !== undefined) {
      // Chrome / Edge: bind each main_frame navigation to the exact DNR policy
      // generation active during loading, and observe subresources for unlisted paths.
      this.api.webRequest.onBeforeRequest.addListener(
        (details: WebRequestDetails) => {
          if (details.type === "main_frame" && details.tabId >= 0) {
            this.observeChromeMainFrameStart(details);
            return;
          }
          this.handleChromeRequestObserve(details);
        },
        { urls: ["https://*/*"] },
      );
      this.api.webRequest.onHeadersReceived.addListener(
        (details: WebRequestDetails) => {
          if (details.type === "main_frame" && details.tabId >= 0) {
            this.observeChromeMainFrameHeaders(details);
          }
        },
        { urls: ["https://*/*"], types: ["main_frame"] },
      );
    }

    // Content script + extension UI messages.
    this.api.runtime.onMessage.addListener((message, sender, sendResponse) => {
      void this.handleMessage(message, sender)
        .then(sendResponse)
        .catch(() => {
          sendResponse({ ok: false, error: "internal-error" });
        });
      return true;
    });

    // Private port from content script to background.
    this.api.runtime.onConnect.addListener((port) => {
      this.handlePortConnect(port);
    });
  }

  private observeChromeMainFrameStart(details: WebRequestDetails): void {
    const prevPending = this.pendingMainFramePolicyByTab.get(details.tabId);
    if (prevPending !== undefined && prevPending.requestId !== details.requestId) {
      const list = this.supersededChromeNavsByTab.get(details.tabId) ?? [];
      list.push({ url: prevPending.url, requestId: prevPending.requestId });
      if (list.length > 8) {
        list.shift();
      }
      this.supersededChromeNavsByTab.set(details.tabId, list);
    }
    const origin = extractHttpsOrigin(details.url);
    if (origin === null) {
      this.pendingMainFramePolicyByTab.delete(details.tabId);
      return;
    }
    const installed = this.installedDnrByOrigin.get(origin);
    const validInstalled =
      this.initCompleted &&
      this.dnrInstalledReady &&
      !this.dnrSyncInFlight &&
      this.grantedEnrolledOrigins.has(origin) &&
      installed !== undefined &&
      installed.permittedSequences.length > 0;
    if (!validInstalled) {
      this.pendingMainFramePolicyByTab.set(details.tabId, {
        origin,
        url: details.url,
        requestId: details.requestId,
        app: null,
        channel: null,
        startGeneration: 0,
        startPermittedSequences: [],
        headersReceived: false,
        headersGeneration: null,
        headersPermittedSequences: null,
        uncertain: true,
      });
      return;
    }
    this.pendingMainFramePolicyByTab.set(details.tabId, {
      origin,
      url: details.url,
      requestId: details.requestId,
      app: installed.app,
      channel: installed.channel,
      startGeneration: installed.generation,
      startPermittedSequences: [...installed.permittedSequences],
      headersReceived: false,
      headersGeneration: null,
      headersPermittedSequences: null,
      uncertain: false,
    });
  }

  private observeChromeMainFrameHeaders(details: WebRequestDetails): void {
    const superseded = this.supersededChromeNavsByTab.get(details.tabId);
    if (superseded?.some((entry) => entry.requestId === details.requestId) === true) {
      return;
    }
    const origin = extractHttpsOrigin(details.url);
    if (origin === null) {
      return;
    }
    const installed = this.installedDnrByOrigin.get(origin);
    const validInstalled =
      this.initCompleted &&
      this.dnrInstalledReady &&
      !this.dnrSyncInFlight &&
      this.grantedEnrolledOrigins.has(origin) &&
      installed !== undefined &&
      installed.permittedSequences.length > 0;
    const existing = this.pendingMainFramePolicyByTab.get(details.tabId);
    if (!validInstalled) {
      this.pendingMainFramePolicyByTab.set(details.tabId, {
        origin,
        url: details.url,
        requestId: details.requestId,
        app: null,
        channel: null,
        startGeneration: 0,
        startPermittedSequences: [],
        headersReceived: true,
        headersGeneration: null,
        headersPermittedSequences: null,
        uncertain: true,
      });
      return;
    }
    if (
      existing !== undefined &&
      existing.requestId === details.requestId &&
      existing.origin === origin
    ) {
      if (
        existing.uncertain ||
        existing.startGeneration !== installed.generation ||
        existing.app !== installed.app ||
        existing.channel !== installed.channel
      ) {
        existing.uncertain = true;
        existing.headersReceived = true;
        existing.headersGeneration = null;
        existing.headersPermittedSequences = null;
      } else {
        existing.headersReceived = true;
        existing.headersGeneration = installed.generation;
        existing.headersPermittedSequences = [...installed.permittedSequences];
      }
      return;
    }
    // Headers arrived without a matching observed onBeforeRequest at the same
    // generation (e.g. startup/reload mid-navigation): fail closed.
    this.pendingMainFramePolicyByTab.set(details.tabId, {
      origin,
      url: details.url,
      requestId: details.requestId,
      app: null,
      channel: null,
      startGeneration: 0,
      startPermittedSequences: [],
      headersReceived: true,
      headersGeneration: null,
      headersPermittedSequences: null,
      uncertain: true,
    });
  }

  private async publishFirefoxVerified(
    tabId: number,
    documentId: string,
    origin: string,
    matchedRelease: VerifiedRelease,
  ): Promise<void> {
    if (this.verdicts.getActiveDocumentId(tabId) !== documentId) {
      return;
    }
    const existing = this.verdicts.getVerdict({ tabId, documentId });
    if (existing?.kind === "mismatch" || existing?.kind === "permission-missing") {
      return;
    }
    const currentEnrolled = this.grantedEnrolledOrigins.get(origin);
    if (
      currentEnrolled === undefined ||
      currentEnrolled.app !== matchedRelease.manifest.app ||
      currentEnrolled.channel !== matchedRelease.manifest.channel
    ) {
      await updateTabBadge(this.api, tabId, null);
      return;
    }
    const permStatus = await this.checkHostPermissionStatus(origin);
    if (this.verdicts.getActiveDocumentId(tabId) !== documentId) {
      return;
    }
    const postPermVerdict = this.verdicts.getVerdict({ tabId, documentId });
    if (permStatus !== "granted") {
      if (postPermVerdict?.kind !== "mismatch") {
        const missing: DocumentVerdictState = {
          kind: "permission-missing",
          origin,
          app: currentEnrolled.app,
          channel: currentEnrolled.channel,
          reason: "host-permission-not-granted",
        };
        this.verdicts.setVerdict({ tabId, documentId }, missing);
        await updateTabBadge(this.api, tabId, missing);
      }
      void this.handlePermissionsRemoved();
      return;
    }
    if (postPermVerdict?.kind === "mismatch" || postPermVerdict?.kind === "permission-missing") {
      return;
    }
    const postPermEnrolled = this.grantedEnrolledOrigins.get(origin);
    if (
      postPermEnrolled === undefined ||
      postPermEnrolled.app !== matchedRelease.manifest.app ||
      postPermEnrolled.channel !== matchedRelease.manifest.channel
    ) {
      await updateTabBadge(this.api, tabId, null);
      return;
    }

    const usedTracker = this.firefoxUsedSequencesByTab.get(tabId);
    const seqSet =
      usedTracker?.documentId === documentId ? usedTracker.sequences : new Set<number>();
    seqSet.add(matchedRelease.manifest.sequence);
    this.firefoxUsedSequencesByTab.set(tabId, { documentId, sequences: seqSet });
    const allUsedSeqs = [...seqSet].sort((a, b) => b - a);

    const fk = floorKey(matchedRelease.manifest.app, matchedRelease.manifest.channel);
    const liveFloor = this.floors[fk] ?? 0;
    const liveAccepted = (this.verifiedByOrigin.get(origin) ?? []).filter(
      (r) =>
        r.manifest.app === matchedRelease.manifest.app &&
        r.manifest.channel === matchedRelease.manifest.channel,
    );
    const liveAcceptedSeqs = new Set(liveAccepted.map((r) => r.manifest.sequence));
    if (allUsedSeqs.some((seq) => seq < liveFloor || !liveAcceptedSeqs.has(seq))) {
      await updateTabBadge(this.api, tabId, null);
      return;
    }

    const v: DocumentVerdictState = {
      kind: "verified",
      origin,
      app: matchedRelease.manifest.app,
      version: matchedRelease.manifest.version,
      channel: matchedRelease.manifest.channel,
      sequence: matchedRelease.manifest.sequence,
      permittedSequences: allUsedSeqs,
      commit: matchedRelease.manifest.source.commit,
      officialKyRelease: matchedRelease.officialKyRelease,
    };
    this.verdicts.setVerdict({ tabId, documentId }, v);
    await updateTabBadge(this.api, tabId, v);
  }

  async handleMainFrameError(details: {
    readonly tabId: number;
    readonly frameId: number;
    readonly url?: string;
    readonly documentId?: string;
  }): Promise<void> {
    if (details.frameId !== 0) {
      return;
    }
    if (details.url !== undefined) {
      const supersededChrome = this.supersededChromeNavsByTab.get(details.tabId);
      const supersededChromeIdx =
        supersededChrome?.findIndex((entry) => entry.url === details.url) ?? -1;
      if (supersededChrome !== undefined && supersededChromeIdx >= 0) {
        supersededChrome.splice(supersededChromeIdx, 1);
        if (supersededChrome.length === 0) {
          this.supersededChromeNavsByTab.delete(details.tabId);
        }
      } else {
        const pendingPolicy = this.pendingMainFramePolicyByTab.get(details.tabId);
        if (pendingPolicy !== undefined && pendingPolicy.url === details.url) {
          this.pendingMainFramePolicyByTab.delete(details.tabId);
        }
      }
    }

    const supersededFirefox = this.supersededFirefoxNavsByTab.get(details.tabId);
    const supersededFirefoxIdx =
      supersededFirefox?.findIndex((entry) =>
        details.documentId !== undefined
          ? entry.documentId === details.documentId
          : details.url !== undefined && entry.url === details.url,
      ) ?? -1;
    if (supersededFirefox !== undefined && supersededFirefoxIdx >= 0) {
      supersededFirefox.splice(supersededFirefoxIdx, 1);
      if (supersededFirefox.length === 0) {
        this.supersededFirefoxNavsByTab.delete(details.tabId);
      }
      return;
    }

    const pendingCommit = this.pendingFirefoxCommitByTab.get(details.tabId);
    const matchesFirefoxPending =
      pendingCommit !== undefined &&
      !pendingCommit.committed &&
      (details.documentId !== undefined
        ? pendingCommit.documentId === details.documentId
        : details.url !== undefined && pendingCommit.url === details.url);

    if (matchesFirefoxPending) {
      this.pendingFirefoxCommitByTab.delete(details.tabId);
      const inFlight = this.inFlightFirefoxMainFrameByTab.get(details.tabId);
      if (inFlight?.documentId === pendingCommit.documentId) {
        this.inFlightFirefoxMainFrameByTab.delete(details.tabId);
      }
      const used = this.firefoxUsedSequencesByTab.get(details.tabId);
      if (used?.documentId === pendingCommit.documentId) {
        this.firefoxUsedSequencesByTab.delete(details.tabId);
      }
      await updateTabBadge(this.api, details.tabId, null);
    }
  }

  async handleMainFrameCommit(details: {
    readonly tabId: number;
    readonly frameId: number;
    readonly url: string;
    readonly documentId?: string;
  }): Promise<void> {
    // Capture and consume this navigation's observed loading policy BEFORE any
    // await. On Chrome/Edge, a document whose request/headers were processed
    // before DNR initialization or while DNR rules were mutating MUST NOT be
    // verified against a newer policy installed afterward.
    const observedPolicy = this.pendingMainFramePolicyByTab.get(details.tabId);
    this.pendingMainFramePolicyByTab.delete(details.tabId);
    const wasReadyBeforeCommit = this.initCompleted && this.dnrInstalledReady;
    const commitSeq = (this.mainFrameCommitSeqByTab.get(details.tabId) ?? 0) + 1;
    this.mainFrameCommitSeqByTab.set(details.tabId, commitSeq);

    // On Chrome/Edge (including after a service-worker restart where the browser
    // still shows a prior green badge), clear the tab verdict and toolbar badge
    // BEFORE awaiting init() so a newly committed document can never inherit a
    // trusted indicator while initialization is pending or if init() fails.
    // Preserve an early document_start mismatch already recorded for this exact documentId.
    if (!this.isFirefox) {
      const earlySameDoc =
        details.documentId !== undefined
          ? this.verdicts.getVerdict({ tabId: details.tabId, documentId: details.documentId })
          : null;
      if (earlySameDoc?.kind !== "mismatch") {
        this.recordClearedTabDoc(details.tabId);
        this.verdicts.clearTab(details.tabId);
        await updateTabBadge(this.api, details.tabId, null);
      }
    }

    await this.init();
    if (this.mainFrameCommitSeqByTab.get(details.tabId) !== commitSeq) {
      return;
    }

    const origin = extractHttpsOrigin(details.url);
    if (origin === null) {
      this.inFlightFirefoxMainFrameByTab.delete(details.tabId);
      this.pendingFirefoxCommitByTab.delete(details.tabId);
      this.firefoxUsedSequencesByTab.delete(details.tabId);
      this.recordClearedTabDoc(details.tabId);
      this.verdicts.clearTab(details.tabId);
      await updateTabBadge(this.api, details.tabId, null);
      return;
    }

    const enrolled = this.enrolledOrigins.get(origin);
    if (enrolled === undefined) {
      this.inFlightFirefoxMainFrameByTab.delete(details.tabId);
      this.pendingFirefoxCommitByTab.delete(details.tabId);
      this.firefoxUsedSequencesByTab.delete(details.tabId);
      this.recordClearedTabDoc(details.tabId);
      this.verdicts.clearTab(details.tabId);
      await updateTabBadge(this.api, details.tabId, null);
      return;
    }

    const hostPermStatus = await this.checkHostPermissionStatus(origin);
    if (this.mainFrameCommitSeqByTab.get(details.tabId) !== commitSeq) {
      return;
    }
    if (hostPermStatus !== "granted") {
      const missingDocId = this.nextDocId(details.tabId, details.documentId);
      this.inFlightFirefoxMainFrameByTab.delete(details.tabId);
      this.pendingFirefoxCommitByTab.delete(details.tabId);
      this.firefoxUsedSequencesByTab.delete(details.tabId);
      const missingVerdict: DocumentVerdictState = {
        kind: "permission-missing",
        origin,
        app: enrolled.app,
        channel: enrolled.channel,
        reason: "host-permission-not-granted",
      };
      this.verdicts.setVerdict({ tabId: details.tabId, documentId: missingDocId }, missingVerdict);
      await updateTabBadge(this.api, details.tabId, missingVerdict);
      if (
        this.grantedEnrolledOrigins.has(origin) ||
        (hostPermStatus === "denied" && enrolled.source === "user")
      ) {
        await this.handlePermissionsRemoved();
      }
      return;
    }

    if (
      !this.grantedEnrolledOrigins.has(origin) ||
      this.inFlightActivationByOrigin.has(origin)
    ) {
      try {
        await this.reconcileGrantedOrigins([origin]);
      } catch {
        // Stay fail-closed if activation fails; a later check can retry.
      }
      if (this.mainFrameCommitSeqByTab.get(details.tabId) !== commitSeq) {
        return;
      }
      const postReconcileEnrolled = this.enrolledOrigins.get(origin);
      if (
        postReconcileEnrolled === undefined ||
        postReconcileEnrolled.app !== enrolled.app ||
        postReconcileEnrolled.channel !== enrolled.channel
      ) {
        this.inFlightFirefoxMainFrameByTab.delete(details.tabId);
        this.pendingFirefoxCommitByTab.delete(details.tabId);
        this.firefoxUsedSequencesByTab.delete(details.tabId);
        this.recordClearedTabDoc(details.tabId);
        this.verdicts.clearTab(details.tabId);
        await updateTabBadge(this.api, details.tabId, null);
        return;
      }
      if (!this.grantedEnrolledOrigins.has(origin)) {
        const recheckStatus = await this.checkHostPermissionStatus(origin);
        if (this.mainFrameCommitSeqByTab.get(details.tabId) !== commitSeq) {
          return;
        }
        if (recheckStatus !== "granted") {
          const missingDocId = this.nextDocId(details.tabId, details.documentId);
          this.inFlightFirefoxMainFrameByTab.delete(details.tabId);
          this.pendingFirefoxCommitByTab.delete(details.tabId);
          this.firefoxUsedSequencesByTab.delete(details.tabId);
          const missingVerdict: DocumentVerdictState = {
            kind: "permission-missing",
            origin,
            app: postReconcileEnrolled.app,
            channel: postReconcileEnrolled.channel,
            reason: "host-permission-not-granted",
          };
          this.verdicts.setVerdict(
            { tabId: details.tabId, documentId: missingDocId },
            missingVerdict,
          );
          await updateTabBadge(this.api, details.tabId, missingVerdict);
          if (recheckStatus === "denied" && postReconcileEnrolled.source === "user") {
            await this.handlePermissionsRemoved();
          }
        }
        return;
      }
    }

    // On Firefox, filterResponseData already reset the tab verdict at main_frame
    // request start and created a one-shot pendingFirefoxCommit entry bound to
    // that exact filtered navigation. Verification is published ONLY after BOTH
    // body verification and this matching commit succeed; any second commit or
    // history/bfcache restore without a fresh filter resets to unknown so a
    // restored document can never inherit a prior document's verdict.
    if (this.isFirefox) {
      const existing = this.verdicts.getActiveTabVerdict(details.tabId);
      const pendingCommit = this.pendingFirefoxCommitByTab.get(details.tabId);
      const activeDocId = this.verdicts.getActiveDocumentId(details.tabId);
      const docIdCompatible =
        pendingCommit !== undefined &&
        (details.documentId === undefined ||
          pendingCommit.documentId === details.documentId ||
          pendingCommit.documentId.startsWith("ff-"));

      if (
        pendingCommit !== undefined &&
        !pendingCommit.committed &&
        pendingCommit.origin === origin &&
        pendingCommit.app === enrolled.app &&
        pendingCommit.channel === enrolled.channel &&
        activeDocId === pendingCommit.documentId &&
        docIdCompatible &&
        existing !== null &&
        existing.origin === origin &&
        existing.app === enrolled.app
      ) {
        if (existing.kind === "mismatch") {
          pendingCommit.committed = true;
          pendingCommit.pendingVerified = null;
          await updateTabBadge(this.api, details.tabId, existing);
          return;
        }
        if (existing.kind === "unknown" && pendingCommit.pendingVerified !== null) {
          pendingCommit.committed = true;
          const matched = pendingCommit.pendingVerified;
          pendingCommit.pendingVerified = null;
          await this.publishFirefoxVerified(
            details.tabId,
            pendingCommit.documentId,
            origin,
            matched,
          );
          return;
        }
        const inFlight = this.inFlightFirefoxMainFrameByTab.get(details.tabId);
        if (
          existing.kind === "unknown" &&
          inFlight !== undefined &&
          inFlight.documentId === pendingCommit.documentId &&
          inFlight.origin === origin &&
          inFlight.app === enrolled.app &&
          inFlight.channel === enrolled.channel
        ) {
          pendingCommit.committed = true;
          await updateTabBadge(this.api, details.tabId, null);
          return;
        }
      }

      const fallbackDocId = this.nextDocId(details.tabId, details.documentId);
      this.inFlightFirefoxMainFrameByTab.delete(details.tabId);
      this.pendingFirefoxCommitByTab.delete(details.tabId);
      this.firefoxUsedSequencesByTab.delete(details.tabId);
      this.verdicts.resetForNavigation(
        { tabId: details.tabId, documentId: fallbackDocId },
        origin,
        enrolled.app,
        enrolled.channel,
      );
      await updateTabBadge(this.api, details.tabId, null);
      return;
    }

    const docId = this.nextDocId(details.tabId, details.documentId);
    this.verdicts.resetForNavigation(
      { tabId: details.tabId, documentId: docId },
      origin,
      enrolled.app,
      enrolled.channel,
    );
    const postResetVerdict = this.verdicts.getVerdict({ tabId: details.tabId, documentId: docId });
    if (postResetVerdict?.kind === "mismatch") {
      await updateTabBadge(this.api, details.tabId, postResetVerdict);
      return;
    }
    // Clear the previous document's toolbar badge immediately before awaiting
    // any refresh or validation so a newly committed document can never inherit
    // a trusted green indicator while refresh is in flight or if refresh fails.
    await updateTabBadge(this.api, details.tabId, null);
    if (this.verdicts.getActiveDocumentId(details.tabId) !== docId) {
      return;
    }

    if (details.url.length > MAX_VERIFIED_URL_LENGTH) {
      await this.recordMismatch({
        tabId: details.tabId,
        documentId: docId,
        origin,
        kind: "unlisted-path",
        resources: [{ path: sanitizeResourcePath(details.url) }],
        reason: "request-url-exceeds-size-cap",
      });
      return;
    }

    // Resolve the exact DNR permitted release sequences active when this
    // document loaded, bound to its exact enrolled app and channel. Withhold
    // verification whenever loading policy was absent, unobserved, uncertain,
    // or belonged to a different app/channel.
    let loadingPermittedSequences: readonly number[] | null = null;
    if (
      wasReadyBeforeCommit &&
      observedPolicy !== undefined &&
      observedPolicy.origin === origin &&
      observedPolicy.app === enrolled.app &&
      observedPolicy.channel === enrolled.channel &&
      !observedPolicy.uncertain &&
      observedPolicy.startGeneration > 0
    ) {
      if (observedPolicy.headersReceived) {
        if (
          observedPolicy.headersGeneration === observedPolicy.startGeneration &&
          observedPolicy.headersPermittedSequences !== null &&
          observedPolicy.headersPermittedSequences.length > 0
        ) {
          loadingPermittedSequences = observedPolicy.headersPermittedSequences;
        }
      } else if (observedPolicy.startPermittedSequences.length > 0) {
        loadingPermittedSequences = observedPolicy.startPermittedSequences;
      }
    }

    // Chrome / Edge: refresh manifests if cooldown expired (or none accepted yet)
    // and synchronize DNR rules before evaluating the committed document.
    await this.maybeRefreshOrigin(enrolled);

    // Re-check document state AND current enrollment after awaiting refresh:
    // if another navigation replaced this document, if enrollment changed
    // app/channel mid-commit, or if a mismatch was recorded in flight, stop.
    if (this.verdicts.getActiveDocumentId(details.tabId) !== docId) {
      return;
    }
    const currentEnrolled = this.grantedEnrolledOrigins.get(origin);
    if (
      currentEnrolled === undefined ||
      currentEnrolled.app !== enrolled.app ||
      currentEnrolled.channel !== enrolled.channel
    ) {
      if (
        this.enrolledOrigins.has(origin) &&
        (await this.checkHostPermissionStatus(origin)) !== "granted"
      ) {
        if (this.verdicts.getActiveDocumentId(details.tabId) === docId) {
          const postVerdict = this.verdicts.getVerdict({ tabId: details.tabId, documentId: docId });
          if (postVerdict?.kind !== "mismatch") {
            const missingVerdict: DocumentVerdictState = {
              kind: "permission-missing",
              origin,
              app: enrolled.app,
              channel: enrolled.channel,
              reason: "host-permission-not-granted",
            };
            this.verdicts.setVerdict({ tabId: details.tabId, documentId: docId }, missingVerdict);
            await updateTabBadge(this.api, details.tabId, missingVerdict);
          }
        }
        return;
      }
      await updateTabBadge(this.api, details.tabId, null);
      return;
    }
    const currentVerdict = this.verdicts.getVerdict({ tabId: details.tabId, documentId: docId });
    if (currentVerdict?.kind === "mismatch" || currentVerdict?.kind === "permission-missing") {
      return;
    }

    const summary = this.summaryByOrigin.get(origin);
    const accepted = summary?.accepted ?? [];
    if (accepted.length === 0) {
      if (summary?.outdatedFloor !== undefined) {
        const outdated: DocumentVerdictState = {
          kind: "outdated-release",
          origin,
          app: enrolled.app,
          channel: enrolled.channel,
          sequence: summary.outdatedFloor.sequence,
          effectiveFloor: summary.outdatedFloor.effectiveFloor,
          reason: `release sequence ${summary.outdatedFloor.sequence} is below floor ${summary.outdatedFloor.effectiveFloor}`,
        };
        this.verdicts.setVerdict({ tabId: details.tabId, documentId: docId }, outdated);
        await updateTabBadge(this.api, details.tabId, outdated);
        return;
      }
      const failKind = summary?.lastFailure?.kind ?? "missing-manifest";
      const failReason = summary?.lastFailure?.reason ?? "no-verified-release";
      await this.recordMismatch({
        tabId: details.tabId,
        documentId: docId,
        origin,
        kind: failKind,
        resources: [{ path: sanitizeResourcePath(details.url) }],
        reason: failReason,
      });
      return;
    }

    // Verify EVERY sequence permitted by the DNR policy that was active when
    // this document loaded is still accepted and >= the current rollback floor.
    // If loading policy was absent/unobserved/uncertain, or if a refresh retired
    // ANY release that this document's CSP still permits, withhold verification
    // until the user reloads under the updated DNR policy.
    const matchingAccepted = accepted.filter(
      (a) => a.manifest.app === enrolled.app && a.manifest.channel === enrolled.channel,
    );
    const currentAcceptedSeqSet = new Set(matchingAccepted.map((a) => a.manifest.sequence));
    const currentFloor = this.floors[floorKey(enrolled.app, enrolled.channel)] ?? 0;

    if (
      loadingPermittedSequences === null ||
      loadingPermittedSequences.length === 0 ||
      loadingPermittedSequences.some((seq) => seq < currentFloor || !currentAcceptedSeqSet.has(seq))
    ) {
      await updateTabBadge(this.api, details.tabId, null);
      return;
    }

    // Derive document path eligibility and displayed release metadata strictly
    // from the releases permitted by this document's own loading DNR policy
    // matching its enrolled app/channel.
    const loadingPermittedSet = new Set(loadingPermittedSequences);
    const loadingAccepted = matchingAccepted.filter((a) =>
      loadingPermittedSet.has(a.manifest.sequence),
    );

    const docPath = sanitizeResourcePath(details.url);
    const pathAllowed = isPathListedInManifests(
      "main_frame",
      docPath,
      loadingAccepted.map((a) => a.manifest),
    );
    if (!pathAllowed) {
      await this.recordMismatch({
        tabId: details.tabId,
        documentId: docId,
        origin,
        kind: "unlisted-path",
        resources: [{ path: docPath }],
        reason: `unlisted document path ${docPath}`,
      });
      return;
    }

    const primary = loadingAccepted[0];
    if (primary === undefined) {
      return;
    }
    const finalPermStatus = await this.checkHostPermissionStatus(origin);
    if (this.verdicts.getActiveDocumentId(details.tabId) !== docId) {
      return;
    }
    const postPermVerdict = this.verdicts.getVerdict({ tabId: details.tabId, documentId: docId });
    if (finalPermStatus !== "granted") {
      if (postPermVerdict?.kind !== "mismatch") {
        const missingVerdict: DocumentVerdictState = {
          kind: "permission-missing",
          origin,
          app: enrolled.app,
          channel: enrolled.channel,
          reason: "host-permission-revoked",
        };
        this.verdicts.setVerdict({ tabId: details.tabId, documentId: docId }, missingVerdict);
        await updateTabBadge(this.api, details.tabId, missingVerdict);
      }
      await this.handlePermissionsRemoved();
      return;
    }
    if (postPermVerdict?.kind === "mismatch" || postPermVerdict?.kind === "permission-missing") {
      return;
    }
    const postPermEnrolled = this.grantedEnrolledOrigins.get(origin);
    if (
      postPermEnrolled === undefined ||
      postPermEnrolled.app !== enrolled.app ||
      postPermEnrolled.channel !== enrolled.channel
    ) {
      await updateTabBadge(this.api, details.tabId, null);
      return;
    }
    const postPermFloor = this.floors[floorKey(enrolled.app, enrolled.channel)] ?? 0;
    const postPermAccepted = (this.verifiedByOrigin.get(origin) ?? []).filter(
      (a) => a.manifest.app === enrolled.app && a.manifest.channel === enrolled.channel,
    );
    const postPermAcceptedSeqs = new Set(postPermAccepted.map((a) => a.manifest.sequence));
    if (
      loadingPermittedSequences.some(
        (seq) => seq < postPermFloor || !postPermAcceptedSeqs.has(seq),
      )
    ) {
      await updateTabBadge(this.api, details.tabId, null);
      return;
    }
    const verified: DocumentVerdictState = {
      kind: "verified",
      origin,
      app: primary.manifest.app,
      version: primary.manifest.version,
      channel: primary.manifest.channel,
      sequence: primary.manifest.sequence,
      permittedSequences: loadingPermittedSequences,
      commit: primary.manifest.source.commit,
      officialKyRelease: primary.officialKyRelease,
    };
    this.verdicts.setVerdict({ tabId: details.tabId, documentId: docId }, verified);
    await updateTabBadge(this.api, details.tabId, verified);
  }

  private handleChromeRequestObserve(details: WebRequestDetails): void {
    if (details.tabId < 0) {
      return;
    }
    const origin = extractHttpsOrigin(details.url);
    if (origin === null) {
      return;
    }
    if (this.grantedEnrolledOrigins.get(origin) === undefined) {
      return;
    }
    const resourceType = classifyResourceType(details.type, details.url);
    if (resourceType === null || resourceType === "main_frame" || resourceType === "sub_frame") {
      return;
    }
    if (
      resourceType !== "script" &&
      resourceType !== "worker" &&
      resourceType !== "object" &&
      resourceType !== "wasm"
    ) {
      return;
    }

    const accepted = this.verifiedByOrigin.get(origin) ?? [];
    const listed =
      details.url.length <= MAX_VERIFIED_URL_LENGTH &&
      isPathListedInManifests(
        resourceType,
        details.url,
        accepted.map((a) => a.manifest),
      );
    if (!listed) {
      const docId = details.documentId ?? this.verdicts.getActiveDocumentId(details.tabId);
      if (docId === null) {
        return;
      }
      const kind: MismatchKind =
        resourceType === "worker" || resourceType === "object"
          ? "csp-violation"
          : "unlisted-path";
      void this.recordMismatch({
        tabId: details.tabId,
        documentId: docId,
        origin,
        kind,
        resources: [{ path: sanitizeResourcePath(details.url) }],
        reason: `unlisted ${resourceType} request`,
      });
    }
  }

  private handlePortConnect(port: ExtensionPort): void {
    if (port.name !== PAGE_PORT_NAME || port.sender === undefined) {
      port.disconnect();
      return;
    }
    const senderCtx = this.buildSenderContext(port.sender);
    const auth = authorizeVerifiedPageSender({
      sender: senderCtx,
      enrolledOrigins: this.grantedEnrolledOrigins,
      verdicts: this.verdicts,
    });
    if (!auth.ok) {
      port.disconnect();
      return;
    }

    const trackedPorts =
      this.activePortsByOrigin.get(auth.origin) ??
      new Set<{ readonly port: ExtensionPort; readonly tabId: number; readonly documentId: string }>();
    const portEntry = { port, tabId: auth.tabId, documentId: auth.documentId };
    trackedPorts.add(portEntry);
    this.activePortsByOrigin.set(auth.origin, trackedPorts);
    port.onDisconnect.addListener(() => {
      const set = this.activePortsByOrigin.get(auth.origin);
      if (set !== undefined) {
        set.delete(portEntry);
        if (set.size === 0) {
          this.activePortsByOrigin.delete(auth.origin);
        }
      }
    });

    port.onMessage.addListener((rawMsg) => {
      // Re-check document verdict and active granted enrollment on EVERY message (spec §6).
      const reauth = authorizeVerifiedPageSender({
        sender: senderCtx,
        enrolledOrigins: this.grantedEnrolledOrigins,
        verdicts: this.verdicts,
      });
      if (!reauth.ok) {
        port.disconnect();
        return;
      }

      const req = parsePagePortRequest(rawMsg);
      if (req === null) {
        return;
      }
      if (!this.verbLimiter.allow(reauth.tabId, req.verb, this.nowMs())) {
        const resp: ExtensionPortResponse = { id: req.id, ok: false, error: "rate-limited" };
        port.postMessage(resp);
        return;
      }

      const resp: ExtensionPortResponse = {
        id: req.id,
        ok: true,
        status: this.buildVerifiedPageStatus(reauth.verdict),
      };
      port.postMessage(resp);
    });
  }

  async handleMessage(
    raw: unknown,
    sender: ExtensionMessageSender,
  ): Promise<unknown> {
    await this.init();
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
      return { ok: false, error: "invalid-message" };
    }
    const msg = raw as Record<string, unknown>;
    const type = msg["type"];
    if (typeof type !== "string") {
      return { ok: false, error: "missing-type" };
    }

    // 1. Messages from isolated-world content script on enrolled origins with host permission.
    if (type.startsWith("kyverify:cs:")) {
      const ctx = this.buildSenderContext(sender);
      // A subframe of an enrolled document (including an about:blank second realm) may
      // only report a violation; it is charged to the tab's top document.
      const subframeReport =
        ctx.frameId !== 0 &&
        (type === "kyverify:cs:csp-violation" ||
          type === "kyverify:cs:sw-detected" ||
          type === "kyverify:cs:script-blocked");
      if (
        ctx.senderId !== ctx.extensionId ||
        (ctx.frameId !== 0 && !subframeReport) ||
        ctx.tabId === undefined ||
        ctx.senderOrigin === undefined ||
        !this.grantedEnrolledOrigins.has(ctx.senderOrigin)
      ) {
        return { ok: false, error: "unauthorized-sender" };
      }

      const docId = subframeReport
        ? this.verdicts.getActiveDocumentId(ctx.tabId)
        : (ctx.documentId ?? this.verdicts.getActiveDocumentId(ctx.tabId));

      if (type === "kyverify:cs:hello") {
        if ((await this.checkHostPermissionStatus(ctx.senderOrigin)) !== "granted") {
          await this.handlePermissionsRemoved();
          return { ok: false, verified: false };
        }
        const auth = authorizeVerifiedPageSender({
          sender: ctx,
          enrolledOrigins: this.grantedEnrolledOrigins,
          verdicts: this.verdicts,
        });
        if (!auth.ok) {
          return { ok: false, verified: false };
        }
        return {
          ok: true,
          verified: true,
          documentId: auth.documentId,
          status: this.buildVerifiedPageStatus(auth.verdict),
        };
      }

      if (type === "kyverify:cs:sw-detected" && docId !== null) {
        await this.recordMismatch({
          tabId: ctx.tabId,
          documentId: docId,
          origin: ctx.senderOrigin,
          kind: "service-worker-controlled",
          resources: [{ path: sanitizeResourcePath(String(msg["scriptUrl"] ?? "/")) }],
          reason: "page is controlled by a service worker",
          allowEarlyBeforeCommit: !this.isFirefox && !subframeReport && ctx.documentId !== undefined,
        });
        return { ok: true };
      }

      if (type === "kyverify:cs:csp-violation" && docId !== null) {
        const blockedPath = sanitizeResourcePath(String(msg["blockedUri"] ?? "/"));
        const directive = String(msg["directive"] ?? "unknown").slice(0, 64);
        await this.recordMismatch({
          tabId: ctx.tabId,
          documentId: docId,
          origin: ctx.senderOrigin,
          kind: "csp-violation",
          resources: [{ path: blockedPath }],
          reason: `CSP violation in ${directive}`,
          allowEarlyBeforeCommit: !this.isFirefox && !subframeReport && ctx.documentId !== undefined,
        });
        return { ok: true };
      }

      if (type === "kyverify:cs:script-blocked" && docId !== null) {
        // The browser refused a listed script's bytes (its integrity no longer matches).
        const path = sanitizeResourcePath(String(msg["path"] ?? "/"));
        const expected = (this.verifiedByOrigin.get(ctx.senderOrigin) ?? [])
          .map((r) => lookupExpectedHash(r.manifest, "script", path))
          .find((h) => h !== undefined);
        await this.recordMismatch({
          tabId: ctx.tabId,
          documentId: docId,
          origin: ctx.senderOrigin,
          kind: "hash-mismatch",
          resources: [expected !== undefined ? { path, expected } : { path }],
          reason: "the browser refused a script's bytes (integrity check failed)",
          allowEarlyBeforeCommit: !this.isFirefox && !subframeReport && ctx.documentId !== undefined,
        });
        return { ok: true };
      }

      if (type === "kyverify:cs:bfcache-restore") {
        const claimedDocId =
          typeof msg["documentId"] === "string" && msg["documentId"].length > 0
            ? msg["documentId"]
            : undefined;
        // Bind restore verification strictly to the restored document's own ID.
        // Never fall back to the tab's active document ID on Firefox, or a
        // restored older document could inherit a newer document's green verdict.
        const restoreDocId = ctx.documentId ?? claimedDocId;
        const activeDocId = this.verdicts.getActiveDocumentId(ctx.tabId);
        const claimedMatchesBrowserDoc =
          ctx.documentId === undefined ||
          claimedDocId === undefined ||
          claimedDocId === ctx.documentId;

        if (
          restoreDocId === undefined ||
          !claimedMatchesBrowserDoc ||
          restoreDocId !== activeDocId
        ) {
          const enrolled = this.enrolledOrigins.get(ctx.senderOrigin);
          if (enrolled !== undefined) {
            const resetDocId = this.nextDocId(ctx.tabId);
            this.inFlightFirefoxMainFrameByTab.delete(ctx.tabId);
            this.pendingFirefoxCommitByTab.delete(ctx.tabId);
            this.firefoxUsedSequencesByTab.delete(ctx.tabId);
            this.verdicts.resetForNavigation(
              { tabId: ctx.tabId, documentId: resetDocId },
              ctx.senderOrigin,
              enrolled.app,
              enrolled.channel,
            );
            await updateTabBadge(this.api, ctx.tabId, null);
          }
          return { ok: true, verified: false };
        }

        const auth = authorizeVerifiedPageSender({
          sender: {
            ...ctx,
            documentId: restoreDocId,
            requireDocumentId: true,
          },
          enrolledOrigins: this.grantedEnrolledOrigins,
          verdicts: this.verdicts,
        });
        if (!auth.ok) {
          const current = this.verdicts.getVerdict({ tabId: ctx.tabId, documentId: restoreDocId });
          await updateTabBadge(this.api, ctx.tabId, current);
          return { ok: true, verified: false };
        }
        return { ok: true, verified: true };
      }

      return { ok: false, error: "unknown-cs-message" };
    }

    // 2. Privileged messages from KyVerify's own extension UI pages ONLY.
    if (!this.isPrivilegedExtensionUiSender(sender)) {
      return { ok: false, error: "forbidden" };
    }

    return this.handleUiMessage(type, msg);
  }

  /** KyVerify's link page; the background builds every request itself (kydrive-link.ts). */
  private handleKyDriveUi(msg: Record<string, unknown>): Promise<unknown> {
    const tabId = msg["tabId"];
    if (typeof tabId !== "number" || !Number.isInteger(tabId) || tabId < 0) return Promise.resolve({ ok: false, error: "invalid" });
    const link = this.kydriveLink;
    switch (msg["step"]) {
      case "status":
        return link.status(tabId);
      case "start":
        return link.start(tabId);
      case "create":
        return link.create(tabId);
      case "restore":
        return link.restore(tabId, msg["recovery"]);
      case "cancel":
        return link.cancel(tabId);
      case "page-devices":
        return link.pageDevices(tabId, msg["account"]);
      case "remove-page-device":
        return link.removePageDevice(tabId, msg["account"], msg["id"]);
      case "forget":
        return link.forget(tabId, msg["account"]);
      default:
        return Promise.resolve({ ok: false, error: "invalid" });
    }
  }

  private async handleUiMessage(
    type: string,
    msg: Record<string, unknown>,
  ): Promise<unknown> {
    switch (type) {
      case "kyverify:ui:get-popup-state": {
        const tabs = await this.api.tabs.query({ active: true, currentWindow: true });
        const activeTab = tabs[0];
        const tabId = activeTab?.id ?? -1;
        const tabUrl = activeTab?.url ?? "";
        const origin = extractHttpsOrigin(tabUrl);
        const initialEnrolled = origin !== null ? this.enrolledOrigins.get(origin) ?? null : null;
        const hostPermStatus: HostPermissionStatus =
          origin !== null ? await this.checkHostPermissionStatus(origin) : "denied";
        let hostPermissionGranted = hostPermStatus === "granted";
        let verdict = tabId >= 0 ? this.verdicts.getActiveTabVerdict(tabId) : null;

        if (initialEnrolled !== null && !hostPermissionGranted) {
          verdict = {
            kind: "permission-missing",
            origin: initialEnrolled.origin,
            app: initialEnrolled.app,
            channel: initialEnrolled.channel,
            reason: "host-permission-not-granted",
          };
          if (tabId >= 0) {
            const activeDocId =
              this.verdicts.getActiveDocumentId(tabId) ?? this.nextDocId(tabId);
            this.verdicts.setVerdict({ tabId, documentId: activeDocId }, verdict);
            await updateTabBadge(this.api, tabId, verdict);
          }
          if (
            this.grantedEnrolledOrigins.has(initialEnrolled.origin) ||
            (hostPermStatus === "denied" && initialEnrolled.source === "user")
          ) {
            await this.handlePermissionsRemoved();
          }
        } else if (
          initialEnrolled !== null &&
          hostPermissionGranted &&
          (!this.grantedEnrolledOrigins.has(initialEnrolled.origin) ||
            this.inFlightActivationByOrigin.has(initialEnrolled.origin))
        ) {
          try {
            await this.reconcileGrantedOrigins([initialEnrolled.origin]);
          } catch {
            // Activation failed; keep fail-closed state below.
          }
          hostPermissionGranted = this.grantedEnrolledOrigins.has(initialEnrolled.origin);
          verdict = tabId >= 0 ? this.verdicts.getActiveTabVerdict(tabId) : null;
        }

        const enrolled = origin !== null ? this.enrolledOrigins.get(origin) ?? null : null;
        return {
          ok: true,
          browser: this.browserInfo,
          version: this.api.runtime.getManifest().version,
          tabId,
          origin,
          enrolled,
          hostPermissionGranted,
          verdict,
          firstRunDismissed: this.firstRunDismissed,
          managedConfig: this.managedConfig,
        };
      }

      case "kyverify:ui:dismiss-first-run": {
        this.firstRunDismissed = true;
        await saveFirstRunDismissed(this.api, true);
        return { ok: true };
      }

      case "kyverify:ui:refresh-manifests": {
        let anyChanged = false;
        for (const enrolled of [...this.enrolledOrigins.values()]) {
          const changed = await this.maybeRefreshOrigin(enrolled, true);
          if (changed) anyChanged = true;
        }
        return { ok: true, changed: anyChanged };
      }

      case "kyverify:ui:get-settings-state": {
        const initialEnrolled = [...this.enrolledOrigins.values()];
        const initialChecks = await Promise.all(
          initialEnrolled.map(async (item) => ({
            item,
            status: await this.checkHostPermissionStatus(item.origin),
          })),
        );

        const toActivate: string[] = [];
        let needsRemovalSync = false;
        for (const { item, status } of initialChecks) {
          if (status === "granted") {
            if (
              !this.grantedEnrolledOrigins.has(item.origin) ||
              this.inFlightActivationByOrigin.has(item.origin)
            ) {
              toActivate.push(item.origin);
            }
          } else if (
            this.grantedEnrolledOrigins.has(item.origin) ||
            (status === "denied" && item.source === "user")
          ) {
            needsRemovalSync = true;
          }
        }

        if (needsRemovalSync) {
          await this.handlePermissionsRemoved();
        }
        if (toActivate.length > 0) {
          try {
            await this.reconcileGrantedOrigins(toActivate);
          } catch {
            // Activation failed; report live grantedEnrolledOrigins state below.
          }
        }

        const enrolledWithPerm = [...this.enrolledOrigins.values()].map((item) => ({
          ...item,
          hostPermissionGranted: this.grantedEnrolledOrigins.has(item.origin),
        }));
        return {
          ok: true,
          browser: this.browserInfo,
          version: this.api.runtime.getManifest().version,
          enrolledOrigins: enrolledWithPerm,
          managedConfig: this.managedConfig,
          zentriPreference: this.zentriPreference,
          floors: this.floors,
          mismatchRecords: this.mismatchRecords,
        };
      }

      case "kyverify:ui:recheck-origin-permission": {
        const originRaw = msg["origin"];
        if (typeof originRaw !== "string") {
          return { ok: false, error: "invalid-origin" };
        }
        const normalized = normalizeHttpsOrigin(originRaw);
        if (normalized === null) {
          return { ok: false, error: "origin-must-be-https" };
        }
        const permStatus = await this.checkHostPermissionStatus(normalized);
        if (permStatus === "granted") {
          await this.handlePermissionsAdded();
        } else {
          await this.handlePermissionsRemoved();
        }
        const hostPermissionGranted = this.enrolledOrigins.has(normalized)
          ? this.grantedEnrolledOrigins.has(normalized)
          : permStatus === "granted";
        return { ok: true, hostPermissionGranted };
      }

      case "kyverify:ui:enrol-origin": {
        const originRaw = msg["origin"];
        const appRaw = msg["app"];
        const channelRaw = msg["channel"] ?? "stable";
        if (
          typeof originRaw !== "string" ||
          !isKyAppId(appRaw) ||
          !isReleaseChannel(channelRaw)
        ) {
          return { ok: false, error: "invalid-enrolment-params" };
        }
        const normalized = normalizeHttpsOrigin(originRaw);
        if (normalized === null) {
          return { ok: false, error: "origin-must-be-https" };
        }
        const existing = this.enrolledOrigins.get(normalized);
        if (existing !== undefined && existing.source !== "user") {
          return { ok: false, error: "origin-controlled-by-builtin-or-policy" };
        }
        if ((await this.checkHostPermissionStatus(normalized)) !== "granted") {
          return { ok: false, error: "host-permission-not-granted" };
        }
        const entry: EnrolledOrigin = {
          origin: normalized,
          app: appRaw,
          channel: channelRaw,
          source: "user",
        };
        const enrolResult = await this.withUserOriginsLock(
          async (): Promise<"ok" | "controlled" | "no-permission"> => {
            const current = this.enrolledOrigins.get(normalized);
            if (current !== undefined && current.source !== "user") {
              return "controlled";
            }
            if ((await this.checkHostPermissionStatus(normalized)) !== "granted") {
              return "no-permission";
            }
            const nextUserOrigins = [
              ...this.userOrigins.filter((o) => o.origin !== normalized),
              entry,
            ];
            await saveUserOrigins(this.api, nextUserOrigins);
            this.userOrigins = nextUserOrigins;
            this.enrolledOrigins = resolveEnrolledOrigins(
              this.managedConfig.origins,
              this.userOrigins,
            );
            this.grantedEnrolledOrigins.set(normalized, entry);
            this.clearOriginRuntimeState(normalized);
            return "ok";
          },
        );
        if (enrolResult === "controlled") {
          return { ok: false, error: "origin-controlled-by-builtin-or-policy" };
        }
        if (enrolResult === "no-permission") {
          return { ok: false, error: "host-permission-not-granted" };
        }
        await this.invalidateUnmatchedEnrollmentVerdicts();
        const resetTabs = this.verdicts.resetPermissionMissingForOrigins(new Set([normalized]));
        for (const item of resetTabs) {
          await updateTabBadge(this.api, item.tabId, item.verdict);
        }

        // Spec §3: clear service workers and HTTP cache on enrolment, install
        // fail-closed LOCKDOWN_CSP immediately before fetching manifests, then
        // sync verified rules.
        await clearOriginServiceWorkersAndCache(this.api, [normalized]);
        await this.syncEnforcementRules();
        await this.refreshOrigin(entry);
        await saveFloors(this.api, this.floors, this.highestSeen);
        await saveCachedEnvelopes(this.api, this.cachedEnvelopes);
        await this.syncContentScripts();
        await this.syncEnforcementRules();
        return { ok: true, entry };
      }

      case "kyverify:ui:remove-origin": {
        const originRaw = msg["origin"];
        if (typeof originRaw !== "string") {
          return { ok: false, error: "invalid-origin" };
        }
        const normalized = normalizeHttpsOrigin(originRaw);
        if (normalized === null) {
          return { ok: false, error: "invalid-origin" };
        }
        const candidateRevokePattern = !isBuiltinHostedOrigin(normalized)
          ? originToMatchPattern(normalized)
          : null;
        const removedOk = await this.withUserOriginsLock(async () => {
          const current = this.enrolledOrigins.get(normalized);
          if (current !== undefined && current.source !== "user") {
            return false;
          }
          const nextUserOrigins = this.userOrigins.filter((o) => o.origin !== normalized);
          await saveUserOrigins(this.api, nextUserOrigins);
          this.userOrigins = nextUserOrigins;
          this.enrolledOrigins = resolveEnrolledOrigins(
            this.managedConfig.origins,
            this.userOrigins,
          );
          this.grantedEnrolledOrigins.delete(normalized);
          this.disconnectPortsForOrigin(normalized);
          this.clearOriginRuntimeState(normalized);
          return true;
        });
        if (!removedOk) {
          return { ok: false, error: "origin-controlled-by-builtin-or-policy" };
        }
        await this.invalidateUnmatchedEnrollmentVerdicts();
        await this.syncContentScripts();
        await this.syncEnforcementRules();
        if (candidateRevokePattern !== null && this.api.permissions !== undefined) {
          const permissionsApi = this.api.permissions;
          await this.withUserOriginsLock(async () => {
            const sharedWithRemaining = [...this.enrolledOrigins.values()].some(
              (other) => originToMatchPattern(other.origin) === candidateRevokePattern,
            );
            if (!sharedWithRemaining) {
              try {
                await permissionsApi.remove({ origins: [candidateRevokePattern] });
              } catch {
                // Best-effort revocation; browser may disallow removing non-optional patterns.
              }
            }
          });
        }
        return { ok: true };
      }

      case "kyverify:ui:set-zentri-preference": {
        if (this.managedConfig.zentri_reports === "off") {
          return { ok: false, error: "managed-disabled" };
        }
        const pref = msg["preference"];
        if (pref !== "ask" && pref !== "always" && pref !== "never") {
          return { ok: false, error: "invalid-preference" };
        }
        await this.updateZentriPreference(pref);
        return { ok: true };
      }

      case "kyverify:ui:get-mismatch": {
        const recordId =
          typeof msg["id"] === "string" && msg["id"].length > 0 ? msg["id"] : null;
        // Return null when an explicitly requested record ID is missing/evicted
        // instead of silently substituting an unrelated incident.
        const record =
          recordId !== null
            ? this.mismatchRecords.find((r) => r.id === recordId) ?? null
            : this.mismatchRecords[0] ?? null;
        if (record === null) {
          return { ok: true, record: null, records: this.mismatchRecords };
        }
        const fk = floorKey(record.app, record.channel);
        const highestSeq = this.highestSeen[fk] ?? null;
        const eligibility = isEligibleForZentriReport({
          record,
          managedConfig: this.managedConfig,
          highestSeenSequence: highestSeq,
        });
        const previewPayload = eligibility.eligible
          ? buildZentriReportPayload({
              record,
              sequence: eligibility.sequence,
              kyverifyVersion: this.api.runtime.getManifest().version,
              browserName: this.browserInfo.name,
              browserVersion: this.browserInfo.majorVersion,
            })
          : null;
        return {
          ok: true,
          record,
          enterprisePending: this.enterpriseDeliveryInFlight.has(record.id),
          zentriPending:
            this.zentriAutoPending.has(record.id) ||
            this.zentriDispatchState.get(record.id) === "sending",
          records: this.mismatchRecords,
          managedConfig: this.managedConfig,
          zentriPreference: this.zentriPreference,
          zentriEligible: eligibility.eligible,
          previewPayload,
        };
      }

      case "kyverify:ui:respond-zentri-report": {
        const recordId = msg["id"];
        const action = msg["action"];
        const remember = msg["remember"] === true;
        if (typeof recordId !== "string" || (action !== "send" && action !== "decline")) {
          return { ok: false, error: "invalid-params" };
        }
        const record = this.mismatchRecords.find((r) => r.id === recordId);
        if (record === undefined) {
          return { ok: false, error: "record-not-found" };
        }

        if (this.managedConfig.zentri_reports === "off") {
          return { ok: false, error: "managed-disabled" };
        }

        if (action === "decline") {
          const dispatchState = this.zentriDispatchState.get(recordId);
          if (
            dispatchState === "sending" ||
            dispatchState === "sent" ||
            record.zentriStatus === "sent"
          ) {
            if (remember) {
              await this.updateZentriPreference("never");
            }
            const latest = this.mismatchRecords.find((r) => r.id === recordId) ?? record;
            return {
              ok: false,
              error: "already-dispatched",
              status: latest.zentriStatus === "sent" ? "sent" : "sending",
              record: latest,
            };
          }

          // Cancel any queued automatic delivery synchronously BEFORE any await
          // so pending recordMismatch work sees "declined" immediately.
          this.zentriAutoPending.delete(recordId);
          this.zentriDispatchState.set(recordId, "declined");
          const initialIdx = this.mismatchRecords.findIndex((r) => r.id === recordId);
          if (initialIdx >= 0) {
            const current = this.mismatchRecords[initialIdx];
            if (current !== undefined) {
              this.mismatchRecords[initialIdx] = {
                ...current,
                zentriStatus: "declined",
              };
            }
          }

          if (remember) {
            await this.updateZentriPreference("never");
          }
          const liveDispatch = this.zentriDispatchState.get(recordId);
          const currentIdx = this.mismatchRecords.findIndex((r) => r.id === recordId);
          const live = currentIdx >= 0 ? this.mismatchRecords[currentIdx] : undefined;
          if (
            liveDispatch === "sending" ||
            liveDispatch === "sent" ||
            live?.zentriStatus === "sent"
          ) {
            return {
              ok: false,
              error: "already-dispatched",
              status: live?.zentriStatus === "sent" ? "sent" : "sending",
              record: live ?? record,
            };
          }
          const updated: LocalMismatchRecord = {
            ...(live ?? record),
            zentriStatus: "declined",
          };
          if (currentIdx >= 0) {
            this.mismatchRecords[currentIdx] = updated;
            await this.persistMismatchRecords();
          }
          return { ok: true, status: "declined", record: updated };
        }

        const existingDispatch = this.zentriDispatchState.get(recordId);
        if (
          existingDispatch === "sending" ||
          existingDispatch === "sent" ||
          record.zentriStatus === "sent"
        ) {
          return {
            ok: true,
            status: record.zentriStatus === "sent" ? "sent" : "sending",
            record,
          };
        }
        this.zentriDispatchState.set(recordId, "sending");

        if (remember) {
          try {
            await this.updateZentriPreference("always");
          } catch (err: unknown) {
            this.zentriDispatchState.delete(recordId);
            throw err;
          }
        }

        const nextStatus = await this.enqueueZentriSend(async () => {
          let outcome: Awaited<ReturnType<typeof sendOptInZentriReport>>;
          try {
            const fk = floorKey(record.app, record.channel);
            outcome = await sendOptInZentriReport({
              record,
              managedConfig: this.managedConfig,
              highestSeenSequence: this.highestSeen[fk] ?? null,
              rateHistory: this.zentriRateHistory,
              pins: this.reportPins,
              kyverifyVersion: this.api.runtime.getManifest().version,
              browserName: this.browserInfo.name,
              browserVersion: this.browserInfo.majorVersion,
              nowMs: this.nowMs(),
              spkiPinBroken: this.firefoxSpkiBroken,
              fetchFn: this.fetchFn,
            });
          } catch {
            this.zentriDispatchState.delete(recordId);
            return "failed" as const;
          }

          if (outcome.status === "sent") {
            this.zentriDispatchState.set(recordId, "sent");
            this.zentriRateHistory = [...outcome.updatedHistory];
            try {
              await saveZentriRateHistory(this.api, this.zentriRateHistory);
            } catch {
              // Keep in-memory history and preserve the confirmed "sent" outcome.
            }
            return "sent" as const;
          }
          if (outcome.status === "rate-limited") {
            this.zentriDispatchState.delete(recordId);
            this.zentriRateHistory = [...outcome.updatedHistory];
            try {
              await saveZentriRateHistory(this.api, this.zentriRateHistory);
            } catch {
              // Keep in-memory history and preserve the "rate-limited" outcome.
            }
            return "rate-limited" as const;
          }
          if (outcome.status === "blocked") {
            this.zentriDispatchState.delete(recordId);
            return "not-offered" as const;
          }
          this.zentriDispatchState.delete(recordId);
          return "failed" as const;
        });

        // Re-locate by recordId and merge into the LIVE record so concurrent
        // updates to the same record (e.g. enterpriseSent flipping to true) and
        // concurrently prepended records are both preserved.
        const currentIdx = this.mismatchRecords.findIndex((r) => r.id === recordId);
        const live = currentIdx >= 0 ? this.mismatchRecords[currentIdx] : undefined;
        const updated: LocalMismatchRecord = {
          ...(live ?? record),
          zentriStatus: nextStatus,
        };
        if (currentIdx >= 0) {
          this.mismatchRecords[currentIdx] = updated;
          await this.persistMismatchRecords();
        }
        return { ok: true, status: nextStatus, record: updated };
      }

      // The unlock passphrase (design §6). The passphrase goes straight to the key worker.
      case "kyverify:ui:kydrive":
        return this.handleKyDriveUi(msg);
      case "kyverify:ui:keys-status":
        return this.keyCore.call({ op: "status" });
      case "kyverify:ui:keys-unlock":
        return this.keyCore.call({ op: "unlock", passphrase: msg["passphrase"] });
      case "kyverify:ui:keys-lock":
        return this.keyCore.call({ op: "lock" });
      case "kyverify:ui:keys-set-passphrase":
        return this.keyCore.call({
          op: "set-passphrase",
          passphrase: msg["passphrase"],
          ...(msg["current"] !== undefined ? { current: msg["current"] } : {}),
        });
      case "kyverify:ui:keys-remove-passphrase":
        return this.keyCore.call({ op: "remove-passphrase", current: msg["current"] });

      default:
        return { ok: false, error: "unknown-ui-message" };
    }
  }
}

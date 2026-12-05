import assert from "node:assert/strict";
import test from "node:test";
import {
  KyVerifyController,
  MANIFEST_REFRESH_INTERVAL_MS,
  MANIFEST_RETRY_INTERVAL_MS,
  MAX_CACHED_ENVELOPES_PER_CHANNEL,
} from "../../src/background/controller.js";
import { PRODUCT_NAME } from "../../src/config/brand.js";
import { extractHttpsOrigin, originToMatchPattern } from "../../src/config/origins.js";
import { bytesToBase64, bytesToUtf8, toBufferSource, utf8ToBytes } from "../../src/core/bytes.js";
import { deriveX25519KeyPair } from "../../src/core/hpke.js";
import type { LocalMismatchRecord } from "../../src/core/report.js";
import {
  INTEGRITY_POLICY_HEADER_NAME,
  INTEGRITY_POLICY_HEADER_VALUE,
  LOCKDOWN_CSP,
} from "../../src/core/csp.js";
import type {
  DnrRule,
  HttpHeader,
  StreamFilter,
  WebExtensionApi,
  WebRequestDetails,
} from "../../src/env/webextension.d.ts";
import {
  makeTestManifest,
  makeTestTrustFixture,
  signTestReleaseEnvelope,
} from "../fixtures/test-keys.js";

function createFakeExtensionApi(options: {
  readonly firefox: boolean;
  readonly storageDelayMs?: number;
  readonly initialLocalData?: Record<string, unknown>;
  readonly managedData?: Record<string, unknown>;
  readonly grantedOrigins?: readonly string[];
  readonly activeTab?: { readonly id: number; readonly url: string };
  readonly onDnrUpdate?: (rules: readonly DnrRule[]) => void;
}) {
  const localData: Record<string, unknown> = { ...(options.initialLocalData ?? {}) };
  const dnrRules: DnrRule[] = [];
  const badgeByTab = new Map<number, string>();
  const titleByTab = new Map<number, string>();
  const grantedPatterns = new Set<string>([
    "https://drive.krotri.app/*",
    "https://mail.krotri.app/*",
    "https://messages.krotri.app/*",
    "https://notes.krotri.app/*",
    ...(options.grantedOrigins ?? []).map((o) => originToMatchPattern(o) ?? o),
  ]);
  const strictPermissions = options.grantedOrigins !== undefined;
  let activeTab = options.activeTab ?? { id: 1, url: "https://drive.krotri.app/" };
  let dnrUpdates = 0;
  let onMessageListener:
    | ((
        message: unknown,
        sender: { readonly id?: string; readonly url?: string },
        sendResponse: (resp: unknown) => void,
      ) => boolean | void)
    | null = null;
  let onConnectListener: ((port: unknown) => void) | null = null;
  let onPermissionsAddedListener:
    | ((perms: { readonly origins?: readonly string[] }) => void)
    | null = null;
  let onPermissionsRemovedListener:
    | ((perms: { readonly origins?: readonly string[] }) => void)
    | null = null;
  let beforeReqListener:
    | ((
        details: WebRequestDetails,
      ) => void | { readonly cancel?: boolean } | Promise<void | { readonly cancel?: boolean }>)
    | null = null;
  let headersReceivedListener:
    | ((
        details: WebRequestDetails,
      ) =>
        | void
        | { readonly responseHeaders?: HttpHeader[] }
        | Promise<void | { readonly responseHeaders?: HttpHeader[] }>)
    | null = null;
  let registeredScripts: Array<{ readonly id: string; readonly matches: readonly string[] }> = [];
  const filtersByReqId = new Map<
    string,
    {
      readonly chunks: Uint8Array[];
      closed: boolean;
      disconnected: boolean;
      filter: StreamFilter;
      readonly done: Promise<void>;
    }
  >();

  const api: WebExtensionApi = {
    runtime: {
      id: "ext-test-id",
      getManifest: () => ({ version: "0.1.0", name: PRODUCT_NAME }),
      getURL: (p: string) => `chrome-extension://ext-test-id/${p}`,
      sendMessage: async () => null,
      connect: () => {
        throw new Error("not used in controller unit test");
      },
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: {
        addListener: (cb) => {
          onMessageListener = cb as typeof onMessageListener;
        },
      },
      onConnect: {
        addListener: (cb) => {
          onConnectListener = cb as typeof onConnectListener;
        },
      },
    },
    storage: {
      local: {
        get: async () => {
          if (options.storageDelayMs) {
            await new Promise((r) => setTimeout(r, options.storageDelayMs));
          }
          return { ...localData };
        },
        set: async (items) => {
          Object.assign(localData, items);
        },
        remove: async () => {},
      },
      ...(options.managedData !== undefined
        ? {
            managed: {
              get: async () => ({ ...options.managedData }),
              set: async () => {},
              remove: async () => {},
            },
          }
        : {}),
      onChanged: { addListener: () => {} },
    },
    action: {
      setBadgeText: async ({ tabId, text }) => {
        if (tabId !== undefined) badgeByTab.set(tabId, text);
      },
      setBadgeBackgroundColor: async () => {},
      setTitle: async ({ tabId, title }) => {
        if (tabId !== undefined) titleByTab.set(tabId, title);
      },
      setIcon: async () => {},
    },
    tabs: {
      query: async () => [activeTab],
      create: async () => ({ id: 2 }),
      sendMessage: async () => undefined,
      onRemoved: { addListener: () => {} },
    },
    browsingData: {
      remove: async () => {},
    },
    permissions: {
      contains: async ({ origins }) => {
        const list = origins ?? [];
        if (list.length === 0) return true;
        if (!strictPermissions) {
          return list.every((o) => o.startsWith("https://") && !o.includes("*."));
        }
        return list.every((o) => grantedPatterns.has(o));
      },
      request: async () => false,
      remove: async ({ origins }) => {
        const list = origins ?? [];
        for (const o of list) {
          grantedPatterns.delete(o);
        }
        return true;
      },
      onAdded: {
        addListener: (cb) => {
          onPermissionsAddedListener = cb;
        },
      },
      onRemoved: {
        addListener: (cb) => {
          onPermissionsRemovedListener = cb;
        },
      },
    },
    scripting: {
      getRegisteredContentScripts: async () =>
        registeredScripts.map((s) => ({
          id: s.id,
          matches: s.matches,
          js: ["content/bridge.js"],
          runAt: "document_start" as const,
          allFrames: false,
        })),
      registerContentScripts: async (scripts) => {
        for (const s of scripts) {
          for (const m of s.matches) {
            if (/^https:\/\/[^/]+:\d+\//.test(m)) {
              throw new Error(`Invalid match pattern with explicit port: ${m}`);
            }
          }
        }
        registeredScripts = scripts.map((s) => ({ id: s.id, matches: [...s.matches] }));
      },
      unregisterContentScripts: async () => {
        registeredScripts = [];
      },
    },
    ...(options.firefox
      ? {}
      : {
          declarativeNetRequest: {
            getDynamicRules: async () => [...dnrRules],
            updateDynamicRules: async ({ removeRuleIds, addRules }) => {
              dnrUpdates += 1;
              const removeSet = new Set(removeRuleIds ?? []);
              const kept = dnrRules.filter((r) => !removeSet.has(r.id));
              dnrRules.length = 0;
              dnrRules.push(...kept, ...(addRules ?? []));
              options.onDnrUpdate?.([...dnrRules]);
            },
          },
        }),
    webRequest: {
      onBeforeRequest: {
        addListener: (cb) => {
          beforeReqListener = cb;
        },
      },
      onHeadersReceived: {
        addListener: (cb) => {
          headersReceivedListener = cb;
        },
      },
      ...(options.firefox
        ? {
            filterResponseData: (requestId: string): StreamFilter => {
              let resolveDone!: () => void;
              const done = new Promise<void>((resolve) => {
                resolveDone = resolve;
              });
              const record = {
                chunks: [] as Uint8Array[],
                closed: false,
                disconnected: false,
                filter: null as unknown as StreamFilter,
                done,
              };
              const filter: StreamFilter = {
                ondata: null,
                onstop: null,
                onerror: null,
                error: "",
                write: (data) => {
                  record.chunks.push(
                    data instanceof Uint8Array ? data : new Uint8Array(data),
                  );
                },
                close: () => {
                  record.closed = true;
                  resolveDone();
                },
                disconnect: () => {
                  record.disconnected = true;
                  resolveDone();
                },
              };
              record.filter = filter;
              filtersByReqId.set(requestId, record);
              return filter;
            },
          }
        : {}),
    },
    webNavigation: {
      onCommitted: { addListener: () => {} },
    },
  };

  return {
    api,
    localData,
    dnrRules,
    badgeByTab,
    titleByTab,
    grantedPatterns,
    setActiveTab: (tab: { readonly id: number; readonly url: string }) => {
      activeTab = tab;
    },
    grantOriginPermission: (origin: string, notify = false) => {
      const pattern = originToMatchPattern(origin) ?? origin;
      grantedPatterns.add(pattern);
      if (notify) {
        onPermissionsAddedListener?.({ origins: [pattern] });
      }
    },
    revokeOriginPermission: (origin: string, notify = false) => {
      const pattern = originToMatchPattern(origin) ?? origin;
      grantedPatterns.delete(pattern);
      if (notify) {
        onPermissionsRemovedListener?.({ origins: [pattern] });
      }
    },
    triggerPortConnect: (port: unknown) => onConnectListener?.(port),
    getDnrUpdates: () => dnrUpdates,
    getRegisteredScripts: () => registeredScripts,
    triggerBeforeRequest: (details: WebRequestDetails) => beforeReqListener?.(details),
    triggerHeadersReceived: (details: WebRequestDetails) => headersReceivedListener?.(details),
    triggerRuntimeMessage: (
      message: unknown,
      sender: { readonly id?: string; readonly url?: string },
    ) =>
      new Promise<unknown>((resolve) => {
        onMessageListener?.(message, sender, resolve);
      }),
    getFilterRecord: (reqId: string) => filtersByReqId.get(reqId),
  };
}

let chromeNavReqCounter = 1;

async function waitForFilterDone(rec: { readonly done: Promise<void> }): Promise<void> {
  await rec.done;
  // Let synchronous callbacks triggered immediately after filter.close()
  // (such as badge updates and mismatch storage writes) settle.
  for (let i = 0; i < 4; i += 1) {
    await new Promise<void>((resolve) => setImmediate(resolve));
  }
}

async function navigateChrome(
  fake: ReturnType<typeof createFakeExtensionApi>,
  controller: KyVerifyController,
  details: {
    readonly tabId: number;
    readonly frameId: number;
    readonly url: string;
    readonly documentId?: string;
  },
): Promise<void> {
  const requestId = `chrome-nav-${chromeNavReqCounter++}`;
  await fake.triggerBeforeRequest({
    requestId,
    url: details.url,
    tabId: details.tabId,
    frameId: details.frameId,
    type: "main_frame",
  });
  await fake.triggerHeadersReceived({
    requestId,
    url: details.url,
    tabId: details.tabId,
    frameId: details.frameId,
    type: "main_frame",
  });
  await controller.handleMainFrameCommit(details);
}

test("concurrent init() callers await shared promise rather than reading uninitialized state", async () => {
  const fx = await makeTestTrustFixture();
  const manifest = await makeTestManifest({ sequence: 42, min_sequence: 39 });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const fake = createFakeExtensionApi({ firefox: false, storageDelayMs: 40 });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });

  // Start init() and immediately invoke a settings message concurrently.
  const initPromise = controller.init();
  const settingsResp = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    {
      id: "ext-test-id",
      url: "chrome-extension://ext-test-id/ui/settings.html",
    },
  )) as { readonly ok: boolean; readonly enrolledOrigins: readonly unknown[] };

  await initPromise;
  assert.equal(settingsResp.ok, true);
  assert.ok(settingsResp.enrolledOrigins.length >= 4);
});

test("Firefox filterResponseData verdict survives webNavigation.onCommitted and authorizes hello", async () => {
  const fx = await makeTestTrustFixture();
  const goodHtml = utf8ToBytes("<!doctype html><html><body>verified</body></html>");
  const manifest = await makeTestManifest({ sequence: 42, min_sequence: 39, htmlBytes: goodHtml });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const fake = createFakeExtensionApi({ firefox: true });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "151" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });

  controller.registerListeners();
  await controller.init();

  // 1. Firefox main_frame request arrives and buffers verified HTML bytes.
  fake.triggerBeforeRequest({
    requestId: "req-100",
    url: "https://drive.krotri.app/",
    tabId: 1,
    frameId: 0,
    type: "main_frame",
  });
  const filterRec = fake.getFilterRecord("req-100");
  assert.ok(filterRec);
  filterRec.filter.ondata?.({ data: toBufferSource(goodHtml) });
  filterRec.filter.onstop?.();
  // Wait for explicit filter completion after async SHA-384 verification.
  await waitForFilterDone(filterRec);
  assert.equal(filterRec.closed, true);

  // 2. Subsequent webNavigation.onCommitted WITHOUT documentId MUST preserve verified verdict.
  await controller.handleMainFrameCommit({
    tabId: 1,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });

  // 3. Content script hello MUST succeed and return verified status!
  const helloResp = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 1, url: "https://drive.krotri.app/" },
    },
  )) as { readonly ok: boolean; readonly verified: boolean; readonly status?: { readonly version: string } };

  assert.equal(helloResp.ok, true);
  assert.equal(helloResp.verified, true);
  assert.equal(helloResp.status?.version, "2026.12.1");

  // 4. Next navigation starts: previous verdict MUST immediately reset to unknown!
  fake.triggerBeforeRequest({
    requestId: "req-101",
    url: "https://drive.krotri.app/",
    tabId: 1,
    frameId: 0,
    type: "main_frame",
  });
  const staleHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 1, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(staleHello.verified, false);
});

test("bounded manifest refresh picks up newly deployed release after TTL and syncs DNR rules", async () => {
  const fx = await makeTestTrustFixture();
  const envV1 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.1",
      sequence: 42,
      min_sequence: 39,
      scriptBytes: utf8ToBytes("console.log('v1');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const envV2 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.2",
      sequence: 43,
      min_sequence: 40,
      scriptBytes: utf8ToBytes("console.log('v2');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let activeEnv = envV1;
  let fetchCount = 0;
  let clockMs = 1_800_000_000_000;

  const fake = createFakeExtensionApi({ firefox: false });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    nowMs: () => clockMs,
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        fetchCount += 1;
        return new Response(JSON.stringify(activeEnv), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });

  controller.registerListeners();
  await controller.init();
  const initialFetches = fetchCount;
  const initialDnrUpdates = fake.getDnrUpdates();

  // Navigate within cooldown: no extra manifest fetch!
  clockMs += 10_000;
  await navigateChrome(fake, controller, {
    tabId: 1,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-v1",
  });
  assert.equal(fetchCount, initialFetches);

  // Deploy v2 and advance clock past MANIFEST_REFRESH_INTERVAL_MS -> refresh runs & DNR syncs!
  activeEnv = envV2;
  clockMs += MANIFEST_REFRESH_INTERVAL_MS + 1000;
  await navigateChrome(fake, controller, {
    tabId: 1,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-v2",
  });

  assert.ok(fetchCount > initialFetches, "manifest should refresh after cooldown");
  assert.ok(fake.getDnrUpdates() > initialDnrUpdates, "DNR rules must resync on new release");

  // doc-v2 loaded under v1's DNR policy before the refresh ran, so it MUST still
  // report v1 (2026.12.1) rather than falsely claiming v2 (2026.12.2)!
  const helloTrigger = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-v2",
      tab: { id: 1, url: "https://drive.krotri.app/" },
    },
  )) as { readonly ok: boolean; readonly verified: boolean; readonly status?: { readonly version: string } };
  assert.equal(helloTrigger.verified, true);
  assert.equal(helloTrigger.status?.version, "2026.12.1");

  // Subsequent navigation loading under the synced DNR policy reports v2 (2026.12.2)!
  await navigateChrome(fake, controller, {
    tabId: 1,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-v2-loaded",
  });
  const helloV2 = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-v2-loaded",
      tab: { id: 1, url: "https://drive.krotri.app/" },
    },
  )) as { readonly ok: boolean; readonly verified: boolean; readonly status?: { readonly version: string } };
  assert.equal(helloV2.verified, true);
  assert.equal(helloV2.status?.version, "2026.12.2");
});

test("startup installs LOCKDOWN_CSP before fetches and keeps intervening navigations unverified", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const timeline: string[] = [];
  let markFetchStarted!: () => void;
  const fetchStarted = new Promise<void>((r) => {
    markFetchStarted = r;
  });
  let releaseFetch!: () => void;
  const fetchGate = new Promise<void>((r) => {
    releaseFetch = r;
  });

  const fake = createFakeExtensionApi({
    firefox: false,
    onDnrUpdate: (rules) => {
      const driveRule = rules.find((r) => r.condition.urlFilter === "|https://drive.krotri.app/");
      const csp = driveRule?.action.responseHeaders.find(
        (h) => h.header === "Content-Security-Policy",
      )?.value;
      timeline.push(csp === LOCKDOWN_CSP ? "dnr:lockdown" : "dnr:verified");
    },
  });

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        timeline.push("fetch:start");
        markFetchStarted();
        await fetchGate;
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });

  controller.registerListeners();
  const initPromise = controller.init();
  await fetchStarted;

  // Lockdown DNR rule MUST be installed BEFORE the first manifest network fetch!
  assert.equal(timeline[0], "dnr:lockdown");

  // Navigation committing WHILE init is still running MUST NOT be retroactively marked verified.
  const earlyNav = navigateChrome(fake, controller, {
    tabId: 5,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-early",
  });
  releaseFetch();
  await Promise.all([initPromise, earlyNav]);

  const earlyHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-early",
      tab: { id: 5, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(earlyHello.verified, false);

  // Subsequent protected navigation AFTER init + DNR completes verifies cleanly.
  await navigateChrome(fake, controller, {
    tabId: 5,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-after",
  });
  const afterHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-after",
      tab: { id: 5, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(afterHello.verified, true);
});

test("Firefox preserves CSP enforcement and stubs tampered HTML for oversized enrolled URLs", async () => {
  const fx = await makeTestTrustFixture();
  const goodHtml = utf8ToBytes("<!doctype html><html><body>good</body></html>");
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39, htmlBytes: goodHtml }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const oversizedUrl = `https://drive.krotri.app/?pad=${"a".repeat(6000)}`;
  assert.equal(extractHttpsOrigin(oversizedUrl), "https://drive.krotri.app");

  const fake = createFakeExtensionApi({ firefox: true });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "151" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // 1. onHeadersReceived MUST still enforce LOCKDOWN_CSP + Integrity-Policy.
  const headerResult = await fake.triggerHeadersReceived({
    requestId: "req-oversized",
    url: oversizedUrl,
    tabId: 9,
    frameId: 0,
    type: "main_frame",
    responseHeaders: [{ name: "Content-Security-Policy", value: "default-src * 'unsafe-inline'" }],
  });
  assert.ok(headerResult && headerResult.responseHeaders);
  const cspHeader = headerResult.responseHeaders.find(
    (h) => h.name.toLowerCase() === "content-security-policy",
  );
  const ipHeader = headerResult.responseHeaders.find(
    (h) => h.name.toLowerCase() === INTEGRITY_POLICY_HEADER_NAME.toLowerCase(),
  );
  assert.equal(cspHeader?.value, LOCKDOWN_CSP);
  assert.equal(ipHeader?.value, INTEGRITY_POLICY_HEADER_VALUE);

  // 2. filterResponseData MUST replace tampered HTML with the blocked stub.
  fake.triggerBeforeRequest({
    requestId: "req-oversized",
    url: oversizedUrl,
    tabId: 9,
    frameId: 0,
    type: "main_frame",
  });
  const rec = fake.getFilterRecord("req-oversized");
  assert.ok(rec);
  const hostileHtml = utf8ToBytes("<html><script>steal()</script></html>");
  rec.filter.ondata?.({ data: toBufferSource(hostileHtml) });
  rec.filter.onstop?.();
  await waitForFilterDone(rec);

  assert.equal(rec.closed, true);
  const writtenText = bytesToUtf8(rec.chunks[0] ?? new Uint8Array(0));
  assert.ok(writtenText.includes(`Blocked by ${PRODUCT_NAME}`));
  assert.equal(writtenText.includes("steal()"), false);
  assert.equal(fake.badgeByTab.get(9), "!");
});

test("raising shared app/channel floor invalidates sibling origin releases, DNR rules, and open verdicts", async () => {
  const fx = await makeTestTrustFixture();
  const envOld = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.0",
      sequence: 40,
      min_sequence: 35,
      scriptBytes: utf8ToBytes("console.log('old-40');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const envNew = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.5",
      sequence: 45,
      min_sequence: 43,
      scriptBytes: utf8ToBytes("console.log('new-45');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let feedServesNew = false;
  let clockMs = 1_800_000_000_000;

  const fake = createFakeExtensionApi({
    firefox: false,
    managedData: {
      origins: [{ origin: "https://drive.corp.example", app: "kydrive-web", channel: "stable" }],
    },
  });

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    nowMs: () => clockMs,
    fetchFn: async (url) => {
      if (url.includes("/releases/kydrive-web/stable.json")) {
        return new Response(JSON.stringify(feedServesNew ? envNew : envOld), { status: 200 });
      }
      if (url.startsWith("https://drive.corp.example/.well-known/kyverify/")) {
        // Enterprise origin stays on obsolete release #40.
        return new Response(JSON.stringify(envOld), { status: 200 });
      }
      if (url.startsWith("https://drive.krotri.app/.well-known/kyverify/")) {
        return new Response(JSON.stringify(feedServesNew ? envNew : envOld), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });

  controller.registerListeners();
  await controller.init();

  // Tab 2 on sibling origin https://drive.corp.example verifies under release #40.
  await navigateChrome(fake, controller, {
    tabId: 2,
    frameId: 0,
    url: "https://drive.corp.example/",
    documentId: "corp-doc-1",
  });
  const beforeHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.corp.example",
      url: "https://drive.corp.example/",
      frameId: 0,
      documentId: "corp-doc-1",
      tab: { id: 2, url: "https://drive.corp.example/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(beforeHello.verified, true);

  // Now feed advances to release #45 (min_sequence=43); ONLY https://drive.krotri.app refreshes!
  feedServesNew = true;
  clockMs += MANIFEST_REFRESH_INTERVAL_MS + 1000;
  await navigateChrome(fake, controller, {
    tabId: 1,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "hosted-doc-2",
  });

  // 1. Sibling origin's DNR rule MUST immediately drop obsolete #40 and revert to LOCKDOWN_CSP!
  const corpRule = fake.dnrRules.find(
    (r) => r.condition.urlFilter === "|https://drive.corp.example/",
  );
  const corpCsp = corpRule?.action.responseHeaders.find(
    (h) => h.header === "Content-Security-Policy",
  )?.value;
  assert.equal(corpCsp, LOCKDOWN_CSP);

  // 2. Sibling origin's already-open verified Tab 2 MUST lose verified status & badge updates to OLD!
  const afterHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.corp.example",
      url: "https://drive.corp.example/",
      frameId: 0,
      documentId: "corp-doc-1",
      tab: { id: 2, url: "https://drive.corp.example/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(afterHello.verified, false);
  assert.equal(fake.badgeByTab.get(2), "OLD");
});

test("Firefox defers interception until enrollment loads and blocks tampered HTML during startup", async () => {
  const fx = await makeTestTrustFixture();
  const goodHtml = utf8ToBytes("<!doctype html><html><body>good</body></html>");
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39, htmlBytes: goodHtml }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let releaseStorage!: () => void;
  const storageGate = new Promise<void>((r) => {
    releaseStorage = r;
  });

  const fake = createFakeExtensionApi({
    firefox: true,
    managedData: {
      origins: [{ origin: "https://drive.corp.example", app: "kydrive-web", channel: "stable" }],
    },
  });
  const origLocalGet = fake.api.storage.local.get;
  fake.api.storage.local.get = async (keys) => {
    await storageGate;
    return origLocalGet(keys);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "151" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  const initPromise = controller.init();

  // BEFORE storage resolves, requests arrive for a managed origin AND an unrelated origin!
  const headerPromise = fake.triggerHeadersReceived({
    requestId: "req-early-ff",
    url: "https://drive.corp.example/",
    tabId: 12,
    frameId: 0,
    type: "main_frame",
    responseHeaders: [{ name: "Content-Security-Policy", value: "default-src * 'unsafe-inline'" }],
  });
  const enrolledBeforeReq = fake.triggerBeforeRequest({
    requestId: "req-early-ff",
    url: "https://drive.corp.example/",
    tabId: 12,
    frameId: 0,
    type: "main_frame",
  });
  const otherBeforeReq = fake.triggerBeforeRequest({
    requestId: "req-other-ff",
    url: "https://unrelated.example/",
    tabId: 13,
    frameId: 0,
    type: "main_frame",
  });

  // Neither request proceeds or attaches a StreamFilter while local enrollment is loading.
  for (let i = 0; i < 4; i += 1) {
    await new Promise<void>((r) => setImmediate(r));
  }
  assert.equal(fake.getFilterRecord("req-early-ff"), undefined);
  assert.equal(fake.getFilterRecord("req-other-ff"), undefined);

  // Release local storage: enrolled request attaches StreamFilter, unrelated request bypasses completely!
  releaseStorage();
  await Promise.all([enrolledBeforeReq, otherBeforeReq]);

  const filterRec = fake.getFilterRecord("req-early-ff");
  assert.ok(filterRec, "enrolled origin must attach filterResponseData before request starts");
  assert.equal(
    fake.getFilterRecord("req-other-ff"),
    undefined,
    "non-enrolled origin must NEVER attach a StreamFilter",
  );

  const hostileHtml = utf8ToBytes("<html><script>evilStartup()</script></html>");
  filterRec.filter.ondata?.({ data: toBufferSource(hostileHtml) });
  filterRec.filter.onstop?.();

  await initPromise;
  const resolvedHeaders = await headerPromise;
  await waitForFilterDone(filterRec);

  // Managed origin received enforced CSP + blocked HTML stub (NO hostile script passed through!).
  assert.ok(resolvedHeaders && resolvedHeaders.responseHeaders);
  const cspVal = resolvedHeaders.responseHeaders.find(
    (h) => h.name.toLowerCase() === "content-security-policy",
  )?.value;
  assert.ok(cspVal && !cspVal.includes("unsafe-inline"));
  assert.equal(filterRec.closed, true);
  const written = bytesToUtf8(filterRec.chunks[0] ?? new Uint8Array(0));
  assert.ok(written.includes(`Blocked by ${PRODUCT_NAME}`));
  assert.equal(written.includes("evilStartup"), false);
});

test("mismatch recorded while manifest refresh is in flight is preserved and never overwritten to verified", async () => {
  const fx = await makeTestTrustFixture();
  const envV1 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let holdNextFetch = false;
  let markRefreshStarted!: () => void;
  const refreshStarted = new Promise<void>((r) => {
    markRefreshStarted = r;
  });
  let releaseRefresh!: () => void;
  const refreshGate = new Promise<void>((r) => {
    releaseRefresh = r;
  });
  let clockMs = 1_800_000_000_000;

  const fake = createFakeExtensionApi({ firefox: false });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    nowMs: () => clockMs,
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        if (holdNextFetch) {
          markRefreshStarted();
          await refreshGate;
        }
        return new Response(JSON.stringify(envV1), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // Trigger a refresh during commit, hold it open, and report a CSP violation for that exact docId!
  holdNextFetch = true;
  clockMs += MANIFEST_REFRESH_INTERVAL_MS + 1000;
  const commitPromise = navigateChrome(fake, controller, {
    tabId: 4,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-race",
  });
  await refreshStarted;

  await controller.handleMessage(
    {
      type: "kyverify:cs:csp-violation",
      directive: "script-src",
      blockedUri: "https://drive.krotri.app/evil.js",
    },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-race",
      tab: { id: 4, url: "https://drive.krotri.app/" },
    },
  );

  releaseRefresh();
  await commitPromise;

  // Document MUST stay mismatch (never overwritten to verified)!
  const hello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-race",
      tab: { id: 4, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(hello.verified, false);
  assert.equal(fake.badgeByTab.get(4), "!");
});

test("non-default port origins register valid portless match patterns while enforcing exact port at runtime", async () => {
  assert.equal(
    originToMatchPattern("https://drive.corp.example:8443"),
    "https://drive.corp.example/*",
  );

  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const fake = createFakeExtensionApi({
    firefox: false,
    managedData: {
      origins: [{ origin: "https://drive.corp.example:8443", app: "kydrive-web" }],
    },
  });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  const registered = fake.getRegisteredScripts();
  assert.equal(registered.length, 1);
  assert.ok(registered[0]?.matches.includes("https://drive.corp.example/*"));
  assert.equal(
    registered[0]?.matches.some((m) => m.includes(":8443")),
    false,
  );

  // Exact enrolled port verifies; sibling port :9443 is refused!
  await navigateChrome(fake, controller, {
    tabId: 8,
    frameId: 0,
    url: "https://drive.corp.example:8443/",
    documentId: "port-ok",
  });
  const okHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.corp.example:8443",
      url: "https://drive.corp.example:8443/",
      frameId: 0,
      documentId: "port-ok",
      tab: { id: 8, url: "https://drive.corp.example:8443/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(okHello.verified, true);

  const wrongPort = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.corp.example:9443",
      url: "https://drive.corp.example:9443/",
      frameId: 0,
      documentId: "port-ok",
      tab: { id: 8, url: "https://drive.corp.example:9443/" },
    },
  )) as { readonly ok: boolean };
  assert.equal(wrongPort.ok, false);
});

test("concurrent mismatch during respond-zentri-report updates the original record by ID without overwriting", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const reportKp = await deriveX25519KeyPair(new Uint8Array(32).fill(0x66));

  let releaseReportSend!: () => void;
  const reportGate = new Promise<void>((r) => {
    releaseReportSend = r;
  });

  const fake = createFakeExtensionApi({ firefox: false });
  let markReportStarted!: () => void;
  const reportStarted = new Promise<void>((r) => {
    markReportStarted = r;
  });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    reportPins: {
      endpointUrl: "https://reports.krotri.app/v1/report",
      primaryKey: { keyId: "test-key", publicKeyBase64: bytesToBase64(reportKp.publicKey) },
      backupKey: null,
      spkiSha256Pins: [],
    },
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url === "https://reports.krotri.app/v1/report") {
        markReportStarted();
        await reportGate;
        return new Response("", { status: 202 });
      }
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  await controller.init();

  // Record mismatch A.
  await controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/a.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-a",
      tab: { id: 1, url: "https://drive.krotri.app/" },
    },
  );

  const beforeState = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly mismatchRecords: readonly LocalMismatchRecord[] };
  const recordAId = beforeState.mismatchRecords[0]?.id;
  assert.ok(recordAId);

  // Start sending report for record A (paused at reportGate).
  const sendPromise = controller.handleMessage(
    { type: "kyverify:ui:respond-zentri-report", id: recordAId, action: "send", remember: false },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  );
  await reportStarted;

  // Concurrently record mismatch B (prepended to mismatchRecords, shifting A from index 0 to 1!).
  await controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/b.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-b",
      tab: { id: 1, url: "https://drive.krotri.app/" },
    },
  );

  releaseReportSend();
  await sendPromise;

  const afterState = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly mismatchRecords: readonly LocalMismatchRecord[] };

  assert.equal(afterState.mismatchRecords.length, 2);
  const recB = afterState.mismatchRecords[0];
  const recA = afterState.mismatchRecords[1];
  assert.ok(recB && recA);
  assert.notEqual(recB.id, recordAId);
  assert.equal(recB.zentriStatus, "pending-ask");
  assert.equal(recA.id, recordAId);
  assert.equal(recA.zentriStatus, "sent");
});

test("mismatch record is persisted before notification fires so clicking mid-delivery finds the exact record", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let markEnterpriseStarted!: () => void;
  const enterpriseStarted = new Promise<void>((r) => {
    markEnterpriseStarted = r;
  });
  let releaseEnterprise!: () => void;
  const enterpriseGate = new Promise<void>((r) => {
    releaseEnterprise = r;
  });
  let notifiedRecordId: string | null = null;

  const fake = createFakeExtensionApi({
    firefox: false,
    managedData: {
      report_endpoint: "https://secops.corp.example/mismatch",
    },
  });
  const apiWithNotif: WebExtensionApi = {
    ...fake.api,
    notifications: {
      create: async (notificationId) => {
        notifiedRecordId = notificationId.replace(/^kyverify-mismatch:/, "");
        return notificationId;
      },
      onClicked: { addListener: () => {} },
    },
  };

  const controller = new KyVerifyController(apiWithNotif, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url === "https://secops.corp.example/mismatch") {
        markEnterpriseStarted();
        await enterpriseGate;
        return new Response("", { status: 202 });
      }
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  await controller.init();

  const mismatchPromise = controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/slow.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-notif",
      tab: { id: 1, url: "https://drive.krotri.app/" },
    },
  );
  await enterpriseStarted;

  // Notification already fired while enterprise delivery is still pending.
  assert.ok(notifiedRecordId, "notification should fire immediately");

  // Clicking the notification RIGHT NOW must find the exact newly created record
  // and report enterprisePending=true so the UI does not show a premature failure!
  const midDelivery = (await controller.handleMessage(
    { type: "kyverify:ui:get-mismatch", id: notifiedRecordId },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as {
    readonly ok: boolean;
    readonly record: LocalMismatchRecord | null;
    readonly enterprisePending?: boolean;
  };
  assert.equal(midDelivery.ok, true);
  assert.equal(midDelivery.record?.id, notifiedRecordId);
  assert.equal(midDelivery.record?.enterpriseSent, false);
  assert.equal(midDelivery.enterprisePending, true);

  // Requesting an explicit unknown/evicted ID MUST return null (never substitute another incident).
  const missingById = (await controller.handleMessage(
    { type: "kyverify:ui:get-mismatch", id: "evicted-or-missing-id" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as { readonly ok: boolean; readonly record: LocalMismatchRecord | null };
  assert.equal(missingById.ok, true);
  assert.equal(missingById.record, null);

  releaseEnterprise();
  await mismatchPromise;

  const afterDelivery = (await controller.handleMessage(
    { type: "kyverify:ui:get-mismatch", id: notifiedRecordId },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as {
    readonly ok: boolean;
    readonly record: LocalMismatchRecord | null;
    readonly enterprisePending?: boolean;
  };
  assert.equal(afterDelivery.record?.id, notifiedRecordId);
  assert.equal(afterDelivery.record?.enterpriseSent, true);
  assert.equal(afterDelivery.enterprisePending, false);
});

test("out-of-order concurrent sibling refreshes never lower the shared floor or restore retired releases", async () => {
  const fx = await makeTestTrustFixture();
  const envOld = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.0",
      sequence: 40,
      min_sequence: 35,
      scriptBytes: utf8ToBytes("console.log('old-40');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const envNew = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.5",
      sequence: 45,
      min_sequence: 43,
      scriptBytes: utf8ToBytes("console.log('new-45');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let holdCorpRefresh = false;
  let markCorpStarted!: () => void;
  const corpStarted = new Promise<void>((r) => {
    markCorpStarted = r;
  });
  let releaseCorpRefresh!: () => void;
  const corpGate = new Promise<void>((r) => {
    releaseCorpRefresh = r;
  });
  let hostedServesNew = false;

  const fake = createFakeExtensionApi({
    firefox: false,
    managedData: {
      origins: [{ origin: "https://drive.corp.example", app: "kydrive-web", channel: "stable" }],
    },
  });

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.startsWith("https://drive.corp.example/.well-known/kyverify/")) {
        if (holdCorpRefresh) {
          markCorpStarted();
          await corpGate;
        }
        return new Response(JSON.stringify(envOld), { status: 200 });
      }
      if (url.startsWith("https://drive.krotri.app/.well-known/kyverify/")) {
        return new Response(JSON.stringify(hostedServesNew ? envNew : envOld), { status: 200 });
      }
      if (url.includes("/releases/kydrive-web/stable.json")) {
        if (holdCorpRefresh && !hostedServesNew) {
          // Simulate corp seeing stale feed before hosted sees new feed.
          markCorpStarted();
          await corpGate;
          return new Response(JSON.stringify(envOld), { status: 200 });
        }
        return new Response(JSON.stringify(hostedServesNew ? envNew : envOld), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  await controller.init();

  // Start corp refresh while it sees old release #40 (paused at corpGate).
  holdCorpRefresh = true;
  const staleCorpRefresh = controller.maybeRefreshOrigin(
    {
      origin: "https://drive.corp.example",
      app: "kydrive-web",
      channel: "stable",
      source: "managed",
    },
    true,
  );
  await corpStarted;

  // Meanwhile, hosted origin refreshes and advances the shared floor to 43!
  hostedServesNew = true;
  await controller.maybeRefreshOrigin(
    {
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      channel: "stable",
      source: "builtin",
    },
    true,
  );

  // Now release the stale corp refresh: it MUST NOT lower the floor or restore #40!
  releaseCorpRefresh();
  await staleCorpRefresh;

  const settings = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly floors: Readonly<Record<string, number>> };
  assert.equal(settings.floors["kydrive-web:stable"], 43);

  const corpRule = fake.dnrRules.find(
    (r) => r.condition.urlFilter === "|https://drive.corp.example/",
  );
  const corpCsp = corpRule?.action.responseHeaders.find(
    (h) => h.header === "Content-Security-Policy",
  )?.value;
  assert.equal(corpCsp, LOCKDOWN_CSP);
});

test("retiring one of two permitted releases invalidates open and committing Chrome documents until reload", async () => {
  const fx = await makeTestTrustFixture();
  const env40 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.0",
      sequence: 40,
      min_sequence: 35,
      scriptBytes: utf8ToBytes("console.log('rel-40');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const env42 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.2",
      sequence: 42,
      min_sequence: 35,
      scriptBytes: utf8ToBytes("console.log('rel-42');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const env42Tight = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.2",
      sequence: 42,
      min_sequence: 41, // retires 40 while retaining 42!
      scriptBytes: utf8ToBytes("console.log('rel-42');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let retired40 = false;
  let clockMs = 1_800_000_000_000;

  const fake = createFakeExtensionApi({ firefox: false });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    nowMs: () => clockMs,
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(retired40 ? [env42Tight] : [env42, env40]), {
          status: 200,
        });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // Tab 1 loads under DNR policy permitting BOTH 42 and 40 -> verified.
  await navigateChrome(fake, controller, {
    tabId: 1,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-open-40-42",
  });
  const openBefore = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-open-40-42",
      tab: { id: 1, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(openBefore.verified, true);

  // Now floor rises to 41 (retiring 40 while keeping 42). Tab 2 commits under the
  // OLD [42, 40] DNR policy and triggers the refresh.
  retired40 = true;
  clockMs += MANIFEST_REFRESH_INTERVAL_MS + 1000;
  await navigateChrome(fake, controller, {
    tabId: 2,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-committing-under-old-policy",
  });

  // 1. Already-open Tab 1 MUST lose verified status (its CSP still permits retired #40)!
  const openAfter = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-open-40-42",
      tab: { id: 1, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(openAfter.verified, false);
  assert.equal(fake.badgeByTab.get(1), "OLD");

  // 2. Tab 2 (loaded under [42, 40] before refresh) MUST NOT become verified!
  const commitAfter = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-committing-under-old-policy",
      tab: { id: 2, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(commitAfter.verified, false);

  // 3. Reloading Tab 2 AFTER DNR updates to [42]-only verifies cleanly!
  await navigateChrome(fake, controller, {
    tabId: 2,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-reloaded-under-42",
  });
  const reloaded = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-reloaded-under-42",
      tab: { id: 2, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(reloaded.verified, true);
});

test("Firefox blocks obsolete response if rollback floor advances during async SHA-384 hashing", async () => {
  const fx = await makeTestTrustFixture();
  const oldHtml = utf8ToBytes("<!doctype html><html><body>old-release-40</body></html>");
  const envOld = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 40, min_sequence: 35, htmlBytes: oldHtml }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const envNew = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      sequence: 45,
      min_sequence: 43,
      htmlBytes: utf8ToBytes("<!doctype html><html><body>new-release-45</body></html>"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let hostedServesNew = false;
  const fake = createFakeExtensionApi({
    firefox: true,
    managedData: {
      origins: [{ origin: "https://drive.corp.example", app: "kydrive-web", channel: "stable" }],
    },
  });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "151" },
    fetchFn: async (url) => {
      if (url.startsWith("https://drive.corp.example/.well-known/kyverify/")) {
        return new Response(JSON.stringify(envOld), { status: 200 });
      }
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(hostedServesNew ? envNew : envOld), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // Pause SHA-384 hashing mid-flight for the next Firefox response!
  const origDigest = globalThis.crypto.subtle.digest.bind(globalThis.crypto.subtle);
  let releaseHash!: () => void;
  const hashGate = new Promise<void>((r) => {
    releaseHash = r;
  });
  let markHashPaused!: () => void;
  const hashPaused = new Promise<void>((r) => {
    markHashPaused = r;
  });
  let pausedOnce = false;
  globalThis.crypto.subtle.digest = (async (alg: AlgorithmIdentifier, data: BufferSource) => {
    if (!pausedOnce && alg === "SHA-384") {
      pausedOnce = true;
      markHashPaused();
      await hashGate;
    }
    return origDigest(alg, data);
  }) as typeof globalThis.crypto.subtle.digest;

  try {
    fake.triggerBeforeRequest({
      requestId: "req-midhash",
      url: "https://drive.corp.example/",
      tabId: 15,
      frameId: 0,
      type: "main_frame",
    });
    const rec = fake.getFilterRecord("req-midhash");
    assert.ok(rec);
    rec.filter.ondata?.({ data: toBufferSource(oldHtml) });
    rec.filter.onstop?.();
    await hashPaused;
    assert.equal(pausedOnce, true);

    // While SHA-384 is paused, sibling origin advances floor to 43 (retiring #40)!
    hostedServesNew = true;
    await controller.maybeRefreshOrigin(
      {
        origin: "https://drive.krotri.app",
        app: "kydrive-web",
        channel: "stable",
        source: "builtin",
      },
      true,
    );

    // Resume hashing -> response MUST be stubbed (NEVER released) and NOT verified!
    releaseHash();
    await waitForFilterDone(rec);

    assert.equal(rec.closed, true);
    const written = bytesToUtf8(rec.chunks[0] ?? new Uint8Array(0));
    assert.ok(written.includes(`Blocked by ${PRODUCT_NAME}`));
    assert.equal(written.includes("old-release-40"), false);

    const hello = (await controller.handleMessage(
      { type: "kyverify:cs:hello" },
      {
        id: "ext-test-id",
        origin: "https://drive.corp.example",
        url: "https://drive.corp.example/",
        frameId: 0,
        tab: { id: 15, url: "https://drive.corp.example/" },
      },
    )) as { readonly verified: boolean };
    assert.equal(hello.verified, false);
  } finally {
    globalThis.crypto.subtle.digest = origDigest;
  }
});

test("Firefox never attaches StreamFilter to non-enrolled startup requests and does not wait on manifest fetches", async () => {
  const fx = await makeTestTrustFixture();
  let releaseStorage!: () => void;
  const storageGate = new Promise<void>((r) => {
    releaseStorage = r;
  });
  let releaseNetwork!: () => void;
  const networkGate = new Promise<void>((r) => {
    releaseNetwork = r;
  });

  const fake = createFakeExtensionApi({ firefox: true });
  const origLocalGet = fake.api.storage.local.get;
  fake.api.storage.local.get = async (keys) => {
    await storageGate;
    return origLocalGet(keys);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "151" },
    fetchFn: async () => {
      await networkGate;
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  const initPromise = controller.init();

  // Request to a non-enrolled CDN arrives during startup while BOTH storage and network are blocked.
  const reqPromise = fake.triggerBeforeRequest({
    requestId: "req-stream-unenrolled",
    url: "https://cdn.unrelated.example/huge-bundle.js",
    tabId: 20,
    frameId: 0,
    type: "script",
  });

  // Release ONLY local storage (manifest network fetches are still blocked!).
  releaseStorage();
  const reqDecision = await reqPromise;

  // Non-enrolled request resolves immediately without waiting for network AND never gets a StreamFilter.
  assert.equal(reqDecision, undefined);
  assert.equal(fake.getFilterRecord("req-stream-unenrolled"), undefined);

  releaseNetwork();
  await initPromise;
});

test("respond-zentri-report merges into live record so concurrent enterpriseSent completion is preserved", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const reportKp = await deriveX25519KeyPair(new Uint8Array(32).fill(0x77));

  let markEnterpriseStarted!: () => void;
  const enterpriseStarted = new Promise<void>((r) => {
    markEnterpriseStarted = r;
  });
  let releaseEnterprise!: () => void;
  const enterpriseGate = new Promise<void>((r) => {
    releaseEnterprise = r;
  });
  let markZentriStarted!: () => void;
  const zentriStarted = new Promise<void>((r) => {
    markZentriStarted = r;
  });
  let releaseZentri!: () => void;
  const zentriGate = new Promise<void>((r) => {
    releaseZentri = r;
  });
  let notifiedRecordId: string | null = null;

  const fake = createFakeExtensionApi({
    firefox: false,
    managedData: {
      report_endpoint: "https://secops.corp.example/mismatch",
    },
  });
  const apiWithNotif: WebExtensionApi = {
    ...fake.api,
    notifications: {
      create: async (notificationId) => {
        notifiedRecordId = notificationId.replace(/^kyverify-mismatch:/, "");
        return notificationId;
      },
      onClicked: { addListener: () => {} },
    },
  };

  const controller = new KyVerifyController(apiWithNotif, {
    trustAnchors: fx.trustAnchors1of1,
    reportPins: {
      endpointUrl: "https://reports.krotri.app/v1/report",
      primaryKey: { keyId: "test-key", publicKeyBase64: bytesToBase64(reportKp.publicKey) },
      backupKey: null,
      spkiSha256Pins: [],
    },
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url === "https://secops.corp.example/mismatch") {
        markEnterpriseStarted();
        await enterpriseGate;
        return new Response("", { status: 202 });
      }
      if (url === "https://reports.krotri.app/v1/report") {
        markZentriStarted();
        await zentriGate;
        return new Response("", { status: 202 });
      }
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  await controller.init();

  const mismatchPromise = controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/z.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-live-merge",
      tab: { id: 1, url: "https://drive.krotri.app/" },
    },
  );
  await enterpriseStarted;
  assert.ok(notifiedRecordId);

  // User starts sending the Krotri report BEFORE enterprise delivery completes
  // (captures initial record with enterpriseSent=false).
  const zentriPromise = controller.handleMessage(
    {
      type: "kyverify:ui:respond-zentri-report",
      id: notifiedRecordId,
      action: "send",
      remember: false,
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  );
  await zentriStarted;

  // Enterprise delivery finishes FIRST (sets enterpriseSent=true on live record).
  releaseEnterprise();
  await mismatchPromise;

  // Now Krotri report finishes SECOND -> MUST preserve enterpriseSent=true AND set zentriStatus="sent"!
  releaseZentri();
  await zentriPromise;

  const after = (await controller.handleMessage(
    { type: "kyverify:ui:get-mismatch", id: notifiedRecordId },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as { readonly record: LocalMismatchRecord | null };
  assert.equal(after.record?.enterpriseSent, true);
  assert.equal(after.record?.zentriStatus, "sent");
});

test("user Krotri report choice made during slow enterprise delivery is preserved when delivery completes", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let markEnterpriseStarted!: () => void;
  const enterpriseStarted = new Promise<void>((r) => {
    markEnterpriseStarted = r;
  });
  let releaseEnterprise!: () => void;
  const enterpriseGate = new Promise<void>((r) => {
    releaseEnterprise = r;
  });
  let notifiedRecordId: string | null = null;

  const fake = createFakeExtensionApi({
    firefox: false,
    managedData: {
      report_endpoint: "https://secops.corp.example/mismatch",
    },
  });
  const apiWithNotif: WebExtensionApi = {
    ...fake.api,
    notifications: {
      create: async (notificationId) => {
        notifiedRecordId = notificationId.replace(/^kyverify-mismatch:/, "");
        return notificationId;
      },
      onClicked: { addListener: () => {} },
    },
  };

  const controller = new KyVerifyController(apiWithNotif, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url === "https://secops.corp.example/mismatch") {
        markEnterpriseStarted();
        await enterpriseGate;
        return new Response("", { status: 202 });
      }
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  await controller.init();

  const mismatchPromise = controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/x.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-choice",
      tab: { id: 1, url: "https://drive.krotri.app/" },
    },
  );
  await enterpriseStarted;
  assert.ok(notifiedRecordId);

  // User declines Krotri report WHILE enterprise delivery is still pending!
  await controller.handleMessage(
    {
      type: "kyverify:ui:respond-zentri-report",
      id: notifiedRecordId,
      action: "decline",
      remember: false,
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  );

  // Now enterprise delivery finishes -> MUST keep zentriStatus="declined" AND set enterpriseSent=true!
  releaseEnterprise();
  await mismatchPromise;

  const after = (await controller.handleMessage(
    { type: "kyverify:ui:get-mismatch", id: notifiedRecordId },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as { readonly record: LocalMismatchRecord | null };
  assert.equal(after.record?.enterpriseSent, true);
  assert.equal(after.record?.zentriStatus, "declined");
});

test("Chrome withholds verification when response headers precede DNR initialization even if commit follows it", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const fake = createFakeExtensionApi({ firefox: false });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();

  // Response headers arrive BEFORE init() / DNR initialization!
  await fake.triggerBeforeRequest({
    requestId: "req-pre-init",
    url: "https://drive.krotri.app/",
    tabId: 30,
    frameId: 0,
    type: "main_frame",
  });
  await fake.triggerHeadersReceived({
    requestId: "req-pre-init",
    url: "https://drive.krotri.app/",
    tabId: 30,
    frameId: 0,
    type: "main_frame",
  });

  // Now DNR initialization finishes completely BEFORE commit!
  await controller.init();

  // Commit arrives AFTER init -> MUST STILL remain unverified because headers preceded DNR!
  await controller.handleMainFrameCommit({
    tabId: 30,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-pre-init",
  });

  const hello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-pre-init",
      tab: { id: 30, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(hello.verified, false);

  // Also test a commit with NO observed request/headers at all (e.g. headers preceded listener registration).
  await controller.handleMainFrameCommit({
    tabId: 31,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-unobserved",
  });
  const unobservedHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-unobserved",
      tab: { id: 31, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(unobservedHello.verified, false);

  // Subsequent reload AFTER init observes active DNR headers and verifies cleanly.
  await navigateChrome(fake, controller, {
    tabId: 30,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-post-init-reload",
  });
  const reloadHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-post-init-reload",
      tab: { id: 30, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(reloadHello.verified, true);
});

test("serialized DNR sync publishes metadata strictly from the installed snapshot when floor advances mid-update", async () => {
  const fx = await makeTestTrustFixture();
  const env40 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.0",
      sequence: 40,
      min_sequence: 35,
      scriptBytes: utf8ToBytes("console.log('rel-40');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const env42 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.2",
      sequence: 42,
      min_sequence: 35,
      scriptBytes: utf8ToBytes("console.log('rel-42');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const env45 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.5",
      sequence: 45,
      min_sequence: 43,
      scriptBytes: utf8ToBytes("console.log('rel-45');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let servePair = false;
  let serveNew45 = false;
  let holdNextDnrUpdate = false;
  let markDnrStarted!: () => void;
  const dnrUpdateStarted = new Promise<void>((r) => {
    markDnrStarted = r;
  });
  let releaseHeldDnrUpdate!: () => void;
  const heldDnrGate = new Promise<void>((r) => {
    releaseHeldDnrUpdate = r;
  });

  const fake = createFakeExtensionApi({
    firefox: false,
    managedData: {
      origins: [{ origin: "https://drive.corp.example", app: "kydrive-web", channel: "stable" }],
    },
  });
  const origUpdateRules = fake.api.declarativeNetRequest!.updateDynamicRules;
  let heldOnce = false;
  fake.api.declarativeNetRequest!.updateDynamicRules = async (opts) => {
    if (holdNextDnrUpdate && !heldOnce) {
      heldOnce = true;
      markDnrStarted();
      await heldDnrGate;
    }
    return origUpdateRules(opts);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.startsWith("https://drive.corp.example/.well-known/kyverify/")) {
        return new Response(JSON.stringify(servePair ? [env42, env40] : env40), { status: 200 });
      }
      if (url.includes("kydrive-web")) {
        if (serveNew45) {
          return new Response(JSON.stringify(env45), { status: 200 });
        }
        return new Response(JSON.stringify(servePair ? [env42, env40] : env40), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // Trigger a refresh on drive.corp.example that changes its rules to [42, 40] and HOLD updateDynamicRules!
  servePair = true;
  holdNextDnrUpdate = true;
  const corpSyncPromise = controller.maybeRefreshOrigin(
    {
      origin: "https://drive.corp.example",
      app: "kydrive-web",
      channel: "stable",
      source: "managed",
    },
    true,
  );
  await dnrUpdateStarted;
  assert.equal(heldOnce, true, "updateDynamicRules should be paused mid-flight");

  // While updateDynamicRules([42, 40]) is STILL pending, a navigation on drive.krotri.app loads
  // under the uncertain mid-update policy, AND hosted refresh advances the shared floor to 43!
  await fake.triggerBeforeRequest({
    requestId: "req-mid-dnr",
    url: "https://drive.krotri.app/",
    tabId: 40,
    frameId: 0,
    type: "main_frame",
  });
  await fake.triggerHeadersReceived({
    requestId: "req-mid-dnr",
    url: "https://drive.krotri.app/",
    tabId: 40,
    frameId: 0,
    type: "main_frame",
  });

  serveNew45 = true;
  const hostedRefreshPromise = controller.maybeRefreshOrigin(
    {
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      channel: "stable",
      source: "builtin",
    },
    true,
  );
  for (let i = 0; i < 4; i += 1) {
    await new Promise<void>((r) => setImmediate(r));
  }

  // Release the held updateDynamicRules -> pass 1 publishes [42, 40], then serialized pass 2 installs [45] / LOCKDOWN!
  releaseHeldDnrUpdate();
  await Promise.all([corpSyncPromise, hostedRefreshPromise]);

  // The document that loaded while updateDynamicRules was pending MUST remain unverified!
  await controller.handleMainFrameCommit({
    tabId: 40,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-mid-dnr",
  });
  const midHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-mid-dnr",
      tab: { id: 40, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(midHello.verified, false);

  // Verify DNR converged to LOCKDOWN_CSP on drive.corp.example (whose #40/#42 were retired by floor 43).
  const corpRule = fake.dnrRules.find(
    (r) => r.condition.urlFilter === "|https://drive.corp.example/",
  );
  const corpCsp = corpRule?.action.responseHeaders.find(
    (h) => h.header === "Content-Security-Policy",
  )?.value;
  assert.equal(corpCsp, LOCKDOWN_CSP);
});

test("declining a report during pending enterprise delivery cancels automatic Krotri send under preference=always", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const reportKp = await deriveX25519KeyPair(new Uint8Array(32).fill(0x88));

  let markEnterprise1Started!: () => void;
  const enterprise1Started = new Promise<void>((r) => {
    markEnterprise1Started = r;
  });
  let releaseEnterprise1!: () => void;
  const enterpriseGate1 = new Promise<void>((r) => {
    releaseEnterprise1 = r;
  });
  let markZentri2Started!: () => void;
  const zentri2Started = new Promise<void>((r) => {
    markZentri2Started = r;
  });
  let releaseZentri2!: () => void;
  const zentriGate2 = new Promise<void>((r) => {
    releaseZentri2 = r;
  });
  let enterpriseCalls = 0;
  let zentriRequests = 0;
  let lastNotifiedId: string | null = null;

  const fake = createFakeExtensionApi({
    firefox: false,
    managedData: {
      report_endpoint: "https://secops.corp.example/mismatch",
    },
  });
  const apiWithNotif: WebExtensionApi = {
    ...fake.api,
    notifications: {
      create: async (notificationId) => {
        lastNotifiedId = notificationId.replace(/^kyverify-mismatch:/, "");
        return notificationId;
      },
      onClicked: { addListener: () => {} },
    },
  };

  const controller = new KyVerifyController(apiWithNotif, {
    trustAnchors: fx.trustAnchors1of1,
    reportPins: {
      endpointUrl: "https://reports.krotri.app/v1/report",
      primaryKey: { keyId: "test-key", publicKeyBase64: bytesToBase64(reportKp.publicKey) },
      backupKey: null,
      spkiSha256Pins: [],
    },
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url === "https://secops.corp.example/mismatch") {
        enterpriseCalls += 1;
        if (enterpriseCalls === 1) {
          markEnterprise1Started();
          await enterpriseGate1;
        }
        return new Response("", { status: 202 });
      }
      if (url === "https://reports.krotri.app/v1/report") {
        zentriRequests += 1;
        markZentri2Started();
        await zentriGate2;
        return new Response("", { status: 202 });
      }
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  await controller.init();

  // Enable preference="always" in settings!
  await controller.handleMessage(
    { type: "kyverify:ui:set-zentri-preference", preference: "always" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );

  // Case 1: Mismatch triggers slow Enterprise delivery; user declines WITHOUT remembering before it finishes.
  const mismatch1 = controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/cancel-me.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-cancel-auto",
      tab: { id: 1, url: "https://drive.krotri.app/" },
    },
  );
  await enterprise1Started;
  const id1 = lastNotifiedId;
  assert.ok(id1);

  const decline1 = (await controller.handleMessage(
    {
      type: "kyverify:ui:respond-zentri-report",
      id: id1,
      action: "decline",
      remember: false,
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as { readonly ok: boolean; readonly status: string };
  assert.equal(decline1.ok, true);
  assert.equal(decline1.status, "declined");

  // Resume Enterprise delivery -> automatic Krotri send MUST NOT happen!
  releaseEnterprise1();
  await mismatch1;

  assert.equal(zentriRequests, 0, "declined report must NEVER be sent to Krotri");
  const rec1 = (await controller.handleMessage(
    { type: "kyverify:ui:get-mismatch", id: id1 },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as { readonly record: LocalMismatchRecord | null };
  assert.equal(rec1.record?.enterpriseSent, true);
  assert.equal(rec1.record?.zentriStatus, "declined");

  // Case 2: If automatic Krotri dispatch is ALREADY in flight when decline arrives, controller MUST NOT confirm local-only!
  const mismatch2 = controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/already-flying.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-in-flight",
      tab: { id: 1, url: "https://drive.krotri.app/" },
    },
  );
  await zentri2Started;
  const id2 = lastNotifiedId;
  assert.ok(id2 && id2 !== id1);
  assert.equal(zentriRequests, 1);

  const lateDecline = (await controller.handleMessage(
    {
      type: "kyverify:ui:respond-zentri-report",
      id: id2,
      action: "decline",
      remember: false,
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as { readonly ok: boolean; readonly error?: string };
  assert.equal(lateDecline.ok, false);
  assert.equal(lateDecline.error, "already-dispatched");

  releaseZentri2();
  await mismatch2;
});

test("Chrome withholds verification when rollback floor and DNR advance between response headers and commit", async () => {
  const fx = await makeTestTrustFixture();
  const envOld = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.0",
      sequence: 40,
      min_sequence: 35,
      scriptBytes: utf8ToBytes("console.log('old-40');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const envNew = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.5",
      sequence: 45,
      min_sequence: 43,
      scriptBytes: utf8ToBytes("console.log('new-45');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let serveNew = false;
  const fake = createFakeExtensionApi({ firefox: false });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(serveNew ? envNew : envOld), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // 1. Response headers are processed under old DNR policy permitting #40.
  await fake.triggerBeforeRequest({
    requestId: "req-between",
    url: "https://drive.krotri.app/",
    tabId: 50,
    frameId: 0,
    type: "main_frame",
  });
  await fake.triggerHeadersReceived({
    requestId: "req-between",
    url: "https://drive.krotri.app/",
    tabId: 50,
    frameId: 0,
    type: "main_frame",
  });

  // 2. BEFORE commit, a refresh advances floor to 43 (retiring #40) and updates DNR to #45!
  serveNew = true;
  await controller.maybeRefreshOrigin(
    {
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      channel: "stable",
      source: "builtin",
    },
    true,
  );

  // 3. Commit arrives AFTER DNR updated -> MUST stay unverified because document loaded under #40!
  await controller.handleMainFrameCommit({
    tabId: 50,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-between",
  });
  const hello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-between",
      tab: { id: 50, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(hello.verified, false);
});

test("concurrent Krotri report sends serialize rate-limit checks and history updates", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const reportKp = await deriveX25519KeyPair(new Uint8Array(32).fill(0x99));

  let zentriRequests = 0;
  let markFirstSendStarted!: () => void;
  const firstSendStarted = new Promise<void>((r) => {
    markFirstSendStarted = r;
  });
  let releaseFirstSend!: () => void;
  const firstSendGate = new Promise<void>((r) => {
    releaseFirstSend = r;
  });

  const fake = createFakeExtensionApi({ firefox: false });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    reportPins: {
      endpointUrl: "https://reports.krotri.app/v1/report",
      primaryKey: { keyId: "test-key", publicKeyBase64: bytesToBase64(reportKp.publicKey) },
      backupKey: null,
      spkiSha256Pins: [],
    },
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url === "https://reports.krotri.app/v1/report") {
        zentriRequests += 1;
        if (zentriRequests === 1) {
          markFirstSendStarted();
          await firstSendGate;
        }
        return new Response("", { status: 202 });
      }
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  await controller.init();

  // Enable preference="always" and fire two concurrent mismatches for the same origin/release.
  await controller.handleMessage(
    { type: "kyverify:ui:set-zentri-preference", preference: "always" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );

  const p1 = controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/dup-1.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-dup-1",
      tab: { id: 1, url: "https://drive.krotri.app/" },
    },
  );
  const p2 = controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/dup-2.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-dup-2",
      tab: { id: 2, url: "https://drive.krotri.app/" },
    },
  );
  await firstSendStarted;
  releaseFirstSend();
  await Promise.all([p1, p2]);

  assert.equal(zentriRequests, 1, "serialized queue must send at most 1 report per origin/release");
  const settings = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly mismatchRecords: readonly LocalMismatchRecord[] };
  const statuses = settings.mismatchRecords.map((r) => r.zentriStatus).sort();
  assert.deepEqual(statuses, ["rate-limited", "sent"]);
});

test("cached envelopes per channel are strictly bounded when releases advance without raising min_sequence", async () => {
  const fx = await makeTestTrustFixture();
  const baseSeq = 40;
  const totalReleases = MAX_CACHED_ENVELOPES_PER_CHANNEL + 4;
  const envelopes: Array<Awaited<ReturnType<typeof signTestReleaseEnvelope>>> = [];
  for (let i = 0; i < totalReleases; i += 1) {
    const seq = baseSeq + i;
    envelopes.push(
      await signTestReleaseEnvelope({
        manifest: await makeTestManifest({
          version: `2026.12.${seq}`,
          sequence: seq,
          min_sequence: baseSeq,
          scriptBytes: utf8ToBytes(`console.log(${seq});`),
        }),
        signers: [fx.releaseKey1],
        logKey: fx.logKey,
        witnesses: [fx.witness1, fx.witness2],
      }),
    );
  }

  let currentIdx = 0;
  let storedSeqs: number[] = [];
  const fake = createFakeExtensionApi({ firefox: false });
  const origSet = fake.api.storage.local.set;
  fake.api.storage.local.set = async (items) => {
    await origSet(items);
    const cache = items["kyverify.cachedEnvelopes"] as
      | Record<string, readonly { readonly manifest: { readonly sequence: number } }[]>
      | undefined;
    if (cache?.["kydrive-web:stable"] !== undefined) {
      storedSeqs = cache["kydrive-web:stable"].map((e) => e.manifest.sequence);
    }
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(envelopes[currentIdx]), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  await controller.init();

  for (currentIdx = 1; currentIdx < envelopes.length; currentIdx += 1) {
    await controller.maybeRefreshOrigin(
      {
        origin: "https://drive.krotri.app",
        app: "kydrive-web",
        channel: "stable",
        source: "builtin",
      },
      true,
    );
  }

  const newestSeq = baseSeq + totalReleases - 1;
  assert.equal(storedSeqs.length, MAX_CACHED_ENVELOPES_PER_CHANNEL);
  assert.equal(storedSeqs[0], newestSeq);
  assert.equal(
    storedSeqs[storedSeqs.length - 1],
    newestSeq - MAX_CACHED_ENVELOPES_PER_CHANNEL + 1,
  );
});

test("Firefox tracks every release used by a document and invalidates when a stylesheet release retires", async () => {
  const fx = await makeTestTrustFixture();
  const html42 = utf8ToBytes("<!doctype html><html><body>rel-42</body></html>");
  const css40 = utf8ToBytes("body { color: #404040; }");
  const css42 = utf8ToBytes("body { color: #424242; }");

  const env40 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.0",
      sequence: 40,
      min_sequence: 35,
      htmlBytes: utf8ToBytes("<!doctype html><html><body>rel-40</body></html>"),
      cssBytes: css40,
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const env42 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.2",
      sequence: 42,
      min_sequence: 35,
      htmlBytes: html42,
      cssBytes: css42,
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const env42Tight = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.2",
      sequence: 42,
      min_sequence: 41, // retires 40 while retaining 42!
      htmlBytes: html42,
      cssBytes: css42,
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let retired40 = false;
  const fake = createFakeExtensionApi({ firefox: true });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "151" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(retired40 ? [env42Tight] : [env42, env40]), {
          status: 200,
        });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // 1. Main frame loads release-42 HTML.
  await fake.triggerBeforeRequest({
    requestId: "req-ff-html-42",
    url: "https://drive.krotri.app/",
    tabId: 60,
    frameId: 0,
    type: "main_frame",
  });
  const htmlRec = fake.getFilterRecord("req-ff-html-42");
  assert.ok(htmlRec);
  htmlRec.filter.ondata?.({ data: toBufferSource(html42) });
  htmlRec.filter.onstop?.();
  await waitForFilterDone(htmlRec);
  await controller.handleMainFrameCommit({
    tabId: 60,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });

  // 2. Document loads release-40 stylesheet (/assets/index-77d0.css).
  await fake.triggerBeforeRequest({
    requestId: "req-ff-css-40",
    url: "https://drive.krotri.app/assets/index-77d0.css",
    tabId: 60,
    frameId: 0,
    type: "stylesheet",
  });
  const cssRec = fake.getFilterRecord("req-ff-css-40");
  assert.ok(cssRec);
  cssRec.filter.ondata?.({ data: toBufferSource(css40) });
  cssRec.filter.onstop?.();
  await waitForFilterDone(cssRec);

  // Document is verified while both 42 and 40 are above floor 35.
  const beforeHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 60, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(beforeHello.verified, true);

  // 3. Advance floor to 41 (retiring release-40 stylesheet while retaining release-42 HTML)!
  retired40 = true;
  await controller.maybeRefreshOrigin(
    {
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      channel: "stable",
      source: "builtin",
    },
    true,
  );

  // Document MUST lose verified status and badge updates to OLD!
  const afterHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 60, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(afterHello.verified, false);
  assert.equal(fake.badgeByTab.get(60), "OLD");
});

test("Firefox preserves in-flight filter documentId when onCommitted fires before filter.onstop", async () => {
  const fx = await makeTestTrustFixture();
  const goodHtml = utf8ToBytes("<!doctype html><html><body>streaming-verified</body></html>");
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39, htmlBytes: goodHtml }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const fake = createFakeExtensionApi({ firefox: true });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "151" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // 1. Main frame request starts and receives partial bytes, NOT stopped yet.
  await fake.triggerBeforeRequest({
    requestId: "req-ff-early-commit",
    url: "https://drive.krotri.app/",
    tabId: 61,
    frameId: 0,
    type: "main_frame",
  });
  const filterRec = fake.getFilterRecord("req-ff-early-commit");
  assert.ok(filterRec);
  filterRec.filter.ondata?.({ data: toBufferSource(goodHtml) });

  // 2. Firefox emits webNavigation.onCommitted BEFORE filter.onstop completes!
  await controller.handleMainFrameCommit({
    tabId: 61,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });

  // Still unknown while hashing hasn't completed.
  const midHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 61, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(midHello.verified, false);

  // 3. filter.onstop completes -> MUST transition cleanly to verified!
  filterRec.filter.onstop?.();
  await waitForFilterDone(filterRec);

  const afterHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 61, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean; readonly status?: { readonly version: string } };
  assert.equal(afterHello.verified, true);
  assert.equal(afterHello.status?.version, "2026.12.1");
});

test("Firefox history and bfcache restores of a retired document after visiting a newer verified document remain unverified", async () => {
  const fx = await makeTestTrustFixture();
  const html40 = utf8ToBytes("<!doctype html><html><body>rel-40</body></html>");
  const html42 = utf8ToBytes("<!doctype html><html><body>rel-42</body></html>");
  const env40 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.0",
      sequence: 40,
      min_sequence: 35,
      htmlBytes: html40,
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const env42 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.2",
      sequence: 42,
      min_sequence: 41, // retires 40!
      htmlBytes: html42,
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let serveNew42 = false;
  const fake = createFakeExtensionApi({ firefox: true });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "151" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(serveNew42 ? env42 : env40), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // 1. Tab 70 visits Doc A (release 40) -> verified.
  await fake.triggerBeforeRequest({
    requestId: "req-doc-a",
    url: "https://drive.krotri.app/",
    tabId: 70,
    frameId: 0,
    type: "main_frame",
  });
  const recA = fake.getFilterRecord("req-doc-a");
  assert.ok(recA);
  recA.filter.ondata?.({ data: toBufferSource(html40) });
  recA.filter.onstop?.();
  await waitForFilterDone(recA);
  await controller.handleMainFrameCommit({
    tabId: 70,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });
  const helloA = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 70, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean; readonly documentId?: string };
  assert.equal(helloA.verified, true);
  assert.ok(helloA.documentId);

  // 2. Release advances to 42 (floor 41 retires 40) and Tab 70 navigates to Doc B (release 42) -> verified.
  serveNew42 = true;
  await controller.maybeRefreshOrigin(
    {
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      channel: "stable",
      source: "builtin",
    },
    true,
  );
  await fake.triggerBeforeRequest({
    requestId: "req-doc-b",
    url: "https://drive.krotri.app/",
    tabId: 70,
    frameId: 0,
    type: "main_frame",
  });
  const recB = fake.getFilterRecord("req-doc-b");
  assert.ok(recB);
  recB.filter.ondata?.({ data: toBufferSource(html42) });
  recB.filter.onstop?.();
  await waitForFilterDone(recB);
  await controller.handleMainFrameCommit({
    tabId: 70,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });
  const helloB = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 70, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(helloB.verified, true);
  assert.equal(fake.badgeByTab.get(70), "OK");

  // 3A. Firefox history restore fires onCommitted WITHOUT a fresh filter -> MUST NOT inherit Doc B's verdict!
  await controller.handleMainFrameCommit({
    tabId: 70,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });
  assert.equal(fake.badgeByTab.get(70), "");
  const afterHistoryRestore = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 70, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(afterHistoryRestore.verified, false);

  // 3B. Re-verify Doc B on Tab 70, then simulate bfcache restore of retired Doc A (pageshow.persisted without onCommitted).
  await fake.triggerBeforeRequest({
    requestId: "req-doc-b2",
    url: "https://drive.krotri.app/",
    tabId: 70,
    frameId: 0,
    type: "main_frame",
  });
  const recB2 = fake.getFilterRecord("req-doc-b2");
  assert.ok(recB2);
  recB2.filter.ondata?.({ data: toBufferSource(html42) });
  recB2.filter.onstop?.();
  await waitForFilterDone(recB2);
  await controller.handleMainFrameCommit({
    tabId: 70,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });
  assert.equal(fake.badgeByTab.get(70), "OK");

  // Restored Doc A sends kyverify:cs:bfcache-restore with Doc A's old documentId -> MUST fail closed & clear badge!
  const bfcacheResp = (await controller.handleMessage(
    { type: "kyverify:cs:bfcache-restore", documentId: helloA.documentId },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 70, url: "https://drive.krotri.app/" },
    },
  )) as { readonly ok: boolean; readonly verified: boolean };
  assert.equal(bfcacheResp.ok, true);
  assert.equal(bfcacheResp.verified, false);
  assert.equal(fake.badgeByTab.get(70), "");

  const helloAfterBfcache = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 70, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(helloAfterBfcache.verified, false);
});

test("unsuccessful manifest refreshes obey bounded retry cooldown while allowing forced refresh", async () => {
  const fx = await makeTestTrustFixture();
  let clockMs = 1_800_000_000_000;
  let fetchCount = 0;

  const fake = createFakeExtensionApi({ firefox: false });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    nowMs: () => clockMs,
    fetchFn: async (url) => {
      if (url.includes("kydrive-web") || url.startsWith("https://drive.krotri.app/")) {
        fetchCount += 1;
      }
      return new Response("", { status: 503 });
    },
  });
  await controller.init();
  const afterInitFetches = fetchCount;
  assert.ok(afterInitFetches > 0);

  // Within retry cooldown: non-forced refresh MUST NOT hit the network again!
  clockMs += 5_000;
  await controller.maybeRefreshOrigin(
    {
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      channel: "stable",
      source: "builtin",
    },
    false,
  );
  assert.equal(fetchCount, afterInitFetches);

  // Forced refresh bypasses retry cooldown.
  await controller.maybeRefreshOrigin(
    {
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      channel: "stable",
      source: "builtin",
    },
    true,
  );
  const afterForcedFetches = fetchCount;
  assert.ok(afterForcedFetches > afterInitFetches);

  // Once retry cooldown elapses, automatic retry runs again.
  clockMs += MANIFEST_RETRY_INTERVAL_MS + 1000;
  await controller.maybeRefreshOrigin(
    {
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      channel: "stable",
      source: "builtin",
    },
    false,
  );
  assert.ok(fetchCount > afterForcedFetches);
});

test("get-mismatch reports zentriPending=true after enterprise delivery finishes until queued Krotri send completes", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const reportKp = await deriveX25519KeyPair(new Uint8Array(32).fill(0x55));

  let releaseZentri!: () => void;
  const zentriGate = new Promise<void>((r) => {
    releaseZentri = r;
  });
  let notifiedId: string | null = null;

  const fake = createFakeExtensionApi({
    firefox: false,
    managedData: {
      report_endpoint: "https://secops.corp.example/mismatch",
    },
  });
  const apiWithNotif: WebExtensionApi = {
    ...fake.api,
    notifications: {
      create: async (notificationId) => {
        notifiedId = notificationId.replace(/^kyverify-mismatch:/, "");
        return notificationId;
      },
      onClicked: { addListener: () => {} },
    },
  };

  let markZentriStarted!: () => void;
  const zentriStarted = new Promise<void>((r) => {
    markZentriStarted = r;
  });
  const controller = new KyVerifyController(apiWithNotif, {
    trustAnchors: fx.trustAnchors1of1,
    reportPins: {
      endpointUrl: "https://reports.krotri.app/v1/report",
      primaryKey: { keyId: "test-key", publicKeyBase64: bytesToBase64(reportKp.publicKey) },
      backupKey: null,
      spkiSha256Pins: [],
    },
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url === "https://secops.corp.example/mismatch") {
        return new Response("", { status: 202 });
      }
      if (url === "https://reports.krotri.app/v1/report") {
        markZentriStarted();
        await zentriGate;
        return new Response("", { status: 202 });
      }
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  await controller.init();
  await controller.handleMessage(
    { type: "kyverify:ui:set-zentri-preference", preference: "always" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );

  const mismatchPromise = controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/auto-poll.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-auto-poll",
      tab: { id: 1, url: "https://drive.krotri.app/" },
    },
  );
  await zentriStarted;
  assert.ok(notifiedId);

  // Enterprise delivery has already finished, while Krotri send is still awaiting zentriGate!
  const mid = (await controller.handleMessage(
    { type: "kyverify:ui:get-mismatch", id: notifiedId },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as {
    readonly enterprisePending?: boolean;
    readonly zentriPending?: boolean;
    readonly record: LocalMismatchRecord | null;
  };
  assert.equal(mid.enterprisePending, false);
  assert.equal(mid.zentriPending, true);
  assert.equal(mid.record?.enterpriseSent, true);

  releaseZentri();
  await mismatchPromise;

  const done = (await controller.handleMessage(
    { type: "kyverify:ui:get-mismatch", id: notifiedId },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as {
    readonly enterprisePending?: boolean;
    readonly zentriPending?: boolean;
    readonly record: LocalMismatchRecord | null;
  };
  assert.equal(done.enterprisePending, false);
  assert.equal(done.zentriPending, false);
  assert.equal(done.record?.zentriStatus, "sent");
});

test("stale Firefox subresource mismatch from previous document does not clobber new navigation verdict or badge", async () => {
  const fx = await makeTestTrustFixture();
  const goodHtml = utf8ToBytes("<!doctype html><html><body>clean-doc</body></html>");
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39, htmlBytes: goodHtml }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const fake = createFakeExtensionApi({ firefox: true });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "151" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // 1. Tab 80 loads Doc A and starts a slow stylesheet request bound to Doc A.
  await fake.triggerBeforeRequest({
    requestId: "req-doc-a-html",
    url: "https://drive.krotri.app/",
    tabId: 80,
    frameId: 0,
    type: "main_frame",
  });
  const docARec = fake.getFilterRecord("req-doc-a-html");
  assert.ok(docARec);
  docARec.filter.ondata?.({ data: toBufferSource(goodHtml) });
  docARec.filter.onstop?.();
  await waitForFilterDone(docARec);
  await controller.handleMainFrameCommit({
    tabId: 80,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });

  await fake.triggerBeforeRequest({
    requestId: "req-doc-a-slow-css",
    url: "https://drive.krotri.app/assets/index-77d0.css",
    tabId: 80,
    frameId: 0,
    type: "stylesheet",
  });
  const slowCssRec = fake.getFilterRecord("req-doc-a-slow-css");
  assert.ok(slowCssRec);

  // 2. Before Doc A's stylesheet finishes, Tab 80 navigates to verified Doc B!
  await fake.triggerBeforeRequest({
    requestId: "req-doc-b-html",
    url: "https://drive.krotri.app/",
    tabId: 80,
    frameId: 0,
    type: "main_frame",
  });
  const docBRec = fake.getFilterRecord("req-doc-b-html");
  assert.ok(docBRec);
  docBRec.filter.ondata?.({ data: toBufferSource(goodHtml) });
  docBRec.filter.onstop?.();
  await waitForFilterDone(docBRec);
  await controller.handleMainFrameCommit({
    tabId: 80,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });
  assert.equal(fake.badgeByTab.get(80), "OK");

  // 3. Now Doc A's stale stylesheet finishes with tampered bytes -> MUST NOT clobber Doc B's verdict or badge!
  slowCssRec.filter.ondata?.({ data: toBufferSource(utf8ToBytes("body { color: red; /* tampered */ }")) });
  slowCssRec.filter.onstop?.();
  await waitForFilterDone(slowCssRec);

  assert.equal(fake.badgeByTab.get(80), "OK");
  const docBHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 80, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(docBHello.verified, true);
});

test("failed syncEnforcementRules during refresh is retried on subsequent refresh even when releases are unchanged", async () => {
  const fx = await makeTestTrustFixture();
  const envV1 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.1",
      sequence: 42,
      min_sequence: 39,
      scriptBytes: utf8ToBytes("console.log('v1');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const envV2 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.2",
      sequence: 43,
      min_sequence: 40,
      scriptBytes: utf8ToBytes("console.log('v2');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let serveV2 = false;
  let failNextDnr = false;
  const fake = createFakeExtensionApi({ firefox: false });
  const origUpdate = fake.api.declarativeNetRequest!.updateDynamicRules;
  fake.api.declarativeNetRequest!.updateDynamicRules = async (opts) => {
    if (failNextDnr) {
      failNextDnr = false;
      throw new Error("transient DNR update failure");
    }
    return origUpdate(opts);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(serveV2 ? envV2 : envV1), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();
  const updatesAfterInit = fake.getDnrUpdates();

  // First refresh via runtime.onMessage publishes v2 in memory, then DNR update transiently
  // rejects -> onMessage listener MUST catch and deliver a structured { ok: false } response!
  serveV2 = true;
  failNextDnr = true;
  const failedResp = (await fake.triggerRuntimeMessage(
    { type: "kyverify:ui:refresh-manifests" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly ok: boolean; readonly error?: string };
  assert.equal(failedResp.ok, false);
  assert.equal(failedResp.error, "internal-error");
  assert.equal(fake.getDnrUpdates(), updatesAfterInit);

  // Subsequent refresh sees identical v2 release set (changed=false), yet MUST retry DNR sync!
  await controller.maybeRefreshOrigin(
    {
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      channel: "stable",
      source: "builtin",
    },
    true,
  );
  assert.ok(fake.getDnrUpdates() > updatesAfterInit, "failed DNR sync must be retried");

  // Navigation now verifies cleanly under the retried v2 DNR policy!
  await navigateChrome(fake, controller, {
    tabId: 85,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-after-dnr-retry",
  });
  const hello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-after-dnr-retry",
      tab: { id: 85, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean; readonly status?: { readonly version: string } };
  assert.equal(hello.verified, true);
  assert.equal(hello.status?.version, "2026.12.2");
});

test("delayed mismatch persistence across navigation to a non-enrolled origin keeps the tab badge cleared", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let holdMismatchSave = false;
  let markSaveStarted!: () => void;
  const saveStarted = new Promise<void>((r) => {
    markSaveStarted = r;
  });
  let releaseSave!: () => void;
  const saveGate = new Promise<void>((r) => {
    releaseSave = r;
  });

  const fake = createFakeExtensionApi({ firefox: false });
  const origSet = fake.api.storage.local.set;
  fake.api.storage.local.set = async (items) => {
    if (holdMismatchSave && "kyverify.mismatchRecords" in items) {
      holdMismatchSave = false;
      markSaveStarted();
      await saveGate;
    }
    return origSet(items);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  await navigateChrome(fake, controller, {
    tabId: 90,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-enrolled-90",
  });
  assert.equal(fake.badgeByTab.get(90), "OK");

  // Trigger a mismatch whose saveMismatchRecords() is delayed.
  holdMismatchSave = true;
  const mismatchPromise = controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/delayed.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-enrolled-90",
      tab: { id: 90, url: "https://drive.krotri.app/" },
    },
  );
  await saveStarted;

  // While saveMismatchRecords is pending, tab 90 navigates to a non-enrolled origin (clearing active doc + badge).
  await controller.handleMainFrameCommit({
    tabId: 90,
    frameId: 0,
    url: "https://unrelated.example/",
    documentId: "doc-unrelated-90",
  });
  assert.equal(fake.badgeByTab.get(90), "");

  // Release delayed save -> badge on unrelated.example MUST remain cleared (NOT overwritten to "!")!
  releaseSave();
  await mismatchPromise;
  assert.equal(fake.badgeByTab.get(90), "");
});

test("failed saveZentriPreference during send with remember=true clears dispatch state so retry or decline works", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let failPrefSave = false;
  const fake = createFakeExtensionApi({ firefox: false });
  const origSet = fake.api.storage.local.set;
  fake.api.storage.local.set = async (items) => {
    if (failPrefSave && "kyverify.zentriPreference" in items) {
      failPrefSave = false;
      throw new Error("QuotaExceededError");
    }
    return origSet(items);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  await controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/quota.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-quota",
      tab: { id: 91, url: "https://drive.krotri.app/" },
    },
  );
  const state = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly mismatchRecords: readonly LocalMismatchRecord[] };
  const recordId = state.mismatchRecords[0]?.id;
  assert.ok(recordId);

  // Send with remember=true fails on preference storage write -> dispatch state MUST NOT stay stuck!
  failPrefSave = true;
  const errResp = (await fake.triggerRuntimeMessage(
    { type: "kyverify:ui:respond-zentri-report", id: recordId, action: "send", remember: true },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as { readonly ok: boolean; readonly error?: string };
  assert.equal(errResp.ok, false);
  assert.equal(errResp.error, "internal-error");

  // Subsequent decline succeeds cleanly (NOT rejected with already-dispatched)!
  const declineResp = (await controller.handleMessage(
    { type: "kyverify:ui:respond-zentri-report", id: recordId, action: "decline", remember: false },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as { readonly ok: boolean; readonly status: string };
  assert.equal(declineResp.ok, true);
  assert.equal(declineResp.status, "declined");
});

test("changing an enrolled origin from beta to stable clears its badge and fails status authorization until reload", async () => {
  const fx = await makeTestTrustFixture();
  const envBeta = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      channel: "beta",
      version: "2026.12.9-beta.1",
      sequence: 50,
      min_sequence: 48,
      scriptBytes: utf8ToBytes("console.log('beta');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const envStable = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      channel: "stable",
      version: "2026.12.1",
      sequence: 42,
      min_sequence: 39,
      scriptBytes: utf8ToBytes("console.log('stable');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let selfHostChannel: "beta" | "stable" = "beta";
  const fake = createFakeExtensionApi({ firefox: false });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.startsWith("https://drive.selfhost.example/")) {
        return new Response(
          JSON.stringify(selfHostChannel === "beta" ? envBeta : envStable),
          { status: 200 },
        );
      }
      if (url.includes("/beta.json")) {
        return new Response(JSON.stringify(envBeta), { status: 200 });
      }
      if (url.includes("/stable.json")) {
        return new Response(JSON.stringify(envStable), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // 1. Enrol self-hosted origin on beta and verify an open document on Tab 95.
  const enrolBeta = (await controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: "https://drive.selfhost.example",
      app: "kydrive-web",
      channel: "beta",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly ok: boolean };
  assert.equal(enrolBeta.ok, true);
  await navigateChrome(fake, controller, {
    tabId: 95,
    frameId: 0,
    url: "https://drive.selfhost.example/",
    documentId: "doc-beta-95",
  });
  const betaHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.selfhost.example",
      url: "https://drive.selfhost.example/",
      frameId: 0,
      documentId: "doc-beta-95",
      tab: { id: 95, url: "https://drive.selfhost.example/" },
    },
  )) as { readonly verified: boolean; readonly status?: { readonly channel: string } };
  assert.equal(betaHello.verified, true);
  assert.equal(betaHello.status?.channel, "beta");
  assert.equal(fake.badgeByTab.get(95), "OK");

  // 2. Switch enrollment channel from beta -> stable!
  selfHostChannel = "stable";
  const enrolStable = (await controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: "https://drive.selfhost.example",
      app: "kydrive-web",
      channel: "stable",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly ok: boolean };
  assert.equal(enrolStable.ok, true);

  // Open beta document MUST immediately lose its badge AND fail status authorization!
  assert.equal(fake.badgeByTab.get(95), "");
  const staleBetaHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.selfhost.example",
      url: "https://drive.selfhost.example/",
      frameId: 0,
      documentId: "doc-beta-95",
      tab: { id: 95, url: "https://drive.selfhost.example/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(staleBetaHello.verified, false);

  // 3. Reloading Tab 95 under stable verifies cleanly under channel="stable"!
  await navigateChrome(fake, controller, {
    tabId: 95,
    frameId: 0,
    url: "https://drive.selfhost.example/",
    documentId: "doc-stable-95",
  });
  const stableHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.selfhost.example",
      url: "https://drive.selfhost.example/",
      frameId: 0,
      documentId: "doc-stable-95",
      tab: { id: 95, url: "https://drive.selfhost.example/" },
    },
  )) as { readonly verified: boolean; readonly status?: { readonly channel: string } };
  assert.equal(stableHello.verified, true);
  assert.equal(stableHello.status?.channel, "stable");
  assert.equal(fake.badgeByTab.get(95), "OK");
});

test("storage failures during mismatch save or rate-history save clean up pending flags and preserve sent outcomes", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const reportKp = await deriveX25519KeyPair(new Uint8Array(32).fill(0xaa));

  let failNextMismatchSave = false;
  let failNextRateHistorySave = false;
  const fake = createFakeExtensionApi({
    firefox: false,
    managedData: {
      report_endpoint: "https://secops.corp.example/mismatch",
    },
  });
  const origSet = fake.api.storage.local.set;
  fake.api.storage.local.set = async (items) => {
    if (failNextMismatchSave && "kyverify.mismatchRecords" in items) {
      failNextMismatchSave = false;
      throw new Error("QuotaExceededError: mismatchRecords");
    }
    if (failNextRateHistorySave && "kyverify.zentriRateHistory" in items) {
      failNextRateHistorySave = false;
      throw new Error("QuotaExceededError: zentriRateHistory");
    }
    return origSet(items);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    reportPins: {
      endpointUrl: "https://reports.krotri.app/v1/report",
      primaryKey: { keyId: "test-key", publicKeyBase64: bytesToBase64(reportKp.publicKey) },
      backupKey: null,
      spkiSha256Pins: [],
    },
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url === "https://secops.corp.example/mismatch" || url === "https://reports.krotri.app/v1/report") {
        return new Response("", { status: 202 });
      }
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // 1. Initial saveMismatchRecords rejects -> pending flags MUST be cleaned up (not stuck true)!
  failNextMismatchSave = true;
  await assert.rejects(
    () =>
      controller.handleMessage(
        { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/fail-save.js" },
        {
          id: "ext-test-id",
          origin: "https://drive.krotri.app",
          url: "https://drive.krotri.app/",
          frameId: 0,
          documentId: "doc-save-fail",
          tab: { id: 96, url: "https://drive.krotri.app/" },
        },
      ),
    /QuotaExceededError: mismatchRecords/,
  );

  const afterSaveFail = (await controller.handleMessage(
    { type: "kyverify:ui:get-mismatch", id: null },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as {
    readonly enterprisePending?: boolean;
    readonly zentriPending?: boolean;
    readonly record: LocalMismatchRecord | null;
  };
  assert.ok(afterSaveFail.record);
  assert.equal(afterSaveFail.enterprisePending, false);
  assert.equal(afterSaveFail.zentriPending, false);

  // 2. Manual Krotri send succeeds at the network, then saveZentriRateHistory throws -> MUST preserve "sent"!
  failNextRateHistorySave = true;
  const sendResp = (await controller.handleMessage(
    {
      type: "kyverify:ui:respond-zentri-report",
      id: afterSaveFail.record.id,
      action: "send",
      remember: false,
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as { readonly ok: boolean; readonly status: string };
  assert.equal(sendResp.ok, true);
  assert.equal(sendResp.status, "sent");

  // Subsequent decline MUST see already-dispatched (proving dispatch state stayed "sent")!
  const lateDecline = (await controller.handleMessage(
    {
      type: "kyverify:ui:respond-zentri-report",
      id: afterSaveFail.record.id,
      action: "decline",
      remember: false,
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as { readonly ok: boolean; readonly error?: string };
  assert.equal(lateDecline.ok, false);
  assert.equal(lateDecline.error, "already-dispatched");
});

test("Firefox stale mismatch completing after navigation to a non-enrolled origin keeps verdict and badge cleared", async () => {
  const fx = await makeTestTrustFixture();
  const goodHtml = utf8ToBytes("<!doctype html><html><body>ok</body></html>");
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39, htmlBytes: goodHtml }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const fake = createFakeExtensionApi({ firefox: true });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "151" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // 1. Enrolled request starts on Tab 97 (still downloading).
  await fake.triggerBeforeRequest({
    requestId: "req-stale-ff-97",
    url: "https://drive.krotri.app/",
    tabId: 97,
    frameId: 0,
    type: "main_frame",
  });
  const rec = fake.getFilterRecord("req-stale-ff-97");
  assert.ok(rec);

  // 2. Tab 97 navigates to an unrelated non-enrolled origin (clearing active doc + badge).
  await controller.handleMainFrameCommit({
    tabId: 97,
    frameId: 0,
    url: "https://unrelated.example/",
  });
  assert.equal(fake.badgeByTab.get(97), "");

  // 3. Old response finishes with tampered bytes -> MUST NOT recreate verdict or set "!" badge on unrelated.example!
  rec.filter.ondata?.({ data: toBufferSource(utf8ToBytes("<html><script>bad()</script></html>")) });
  rec.filter.onstop?.();
  await waitForFilterDone(rec);

  assert.equal(fake.badgeByTab.get(97), "");
  const popup = (await controller.handleMessage(
    { type: "kyverify:ui:get-popup-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/popup.html" },
  )) as { readonly ok: boolean };
  assert.equal(popup.ok, true);
  // Active document on Tab 97 MUST still be cleared (no resurrected mismatch verdict).
  const hello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 97, url: "https://unrelated.example/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(hello.verified, false);
});

test("delayed failed remembered-send save preserves a subsequently saved never preference", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let holdFirstAlwaysSave = false;
  let markAlwaysStarted!: () => void;
  const alwaysSaveStarted = new Promise<void>((r) => {
    markAlwaysStarted = r;
  });
  let releaseAlwaysFail!: () => void;
  const alwaysFailGate = new Promise<void>((r) => {
    releaseAlwaysFail = r;
  });

  const fake = createFakeExtensionApi({ firefox: false });
  const origSet = fake.api.storage.local.set;
  fake.api.storage.local.set = async (items) => {
    if (holdFirstAlwaysSave && items["kyverify.zentriPreference"] === "always") {
      holdFirstAlwaysSave = false;
      markAlwaysStarted();
      await alwaysFailGate;
      throw new Error("QuotaExceededError: delayed always save");
    }
    return origSet(items);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // Start from preference="always" so rollback would otherwise restore "always" over a newer "never"!
  await controller.handleMessage(
    { type: "kyverify:ui:set-zentri-preference", preference: "always" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );
  await controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/pref-race.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-pref-race",
      tab: { id: 98, url: "https://drive.krotri.app/" },
    },
  );
  const state = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly mismatchRecords: readonly LocalMismatchRecord[] };
  const recordId = state.mismatchRecords[0]?.id;
  assert.ok(recordId);

  // Start remembered send whose preference save hangs and will reject.
  holdFirstAlwaysSave = true;
  const failedSendPromise = fake.triggerRuntimeMessage(
    { type: "kyverify:ui:respond-zentri-report", id: recordId, action: "send", remember: true },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  );
  await alwaysSaveStarted;

  // While that save is pending, user opts out with preference="never" (queued behind it and succeeds!).
  const neverPromise = controller.handleMessage(
    { type: "kyverify:ui:set-zentri-preference", preference: "never" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );

  // Release the older failing save -> serialized queue applies the newer "never" choice cleanly!
  releaseAlwaysFail();
  await Promise.all([failedSendPromise, neverPromise]);

  const afterSettings = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly zentriPreference: string };
  assert.equal(afterSettings.zentriPreference, "never");

  // Overlapping double failure: starting from "never", both "always" and "ask" fail -> stays "never"!
  let failBoth = true;
  const origSetAfter = fake.api.storage.local.set;
  fake.api.storage.local.set = async (items) => {
    if (failBoth && "kyverify.zentriPreference" in items) {
      throw new Error("QuotaExceededError: both fail");
    }
    return origSetAfter(items);
  };
  const pFail1 = fake.triggerRuntimeMessage(
    { type: "kyverify:ui:set-zentri-preference", preference: "always" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );
  const pFail2 = fake.triggerRuntimeMessage(
    { type: "kyverify:ui:set-zentri-preference", preference: "ask" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );
  await Promise.all([pFail1, pFail2]);
  failBoth = false;

  const afterDoubleFail = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly zentriPreference: string };
  assert.equal(afterDoubleFail.zentriPreference, "never");
});

test("in-flight beta refresh completing after re-enrolling origin on stable is discarded", async () => {
  const fx = await makeTestTrustFixture();
  const envBeta = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      channel: "beta",
      version: "2026.12.9-beta.1",
      sequence: 50,
      min_sequence: 48,
      scriptBytes: utf8ToBytes("console.log('beta');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const envStable = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      channel: "stable",
      version: "2026.12.1",
      sequence: 42,
      min_sequence: 39,
      scriptBytes: utf8ToBytes("console.log('stable');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let holdBetaFetch = false;
  let markBetaStarted!: () => void;
  const betaStarted = new Promise<void>((r) => {
    markBetaStarted = r;
  });
  let releaseBetaFetch!: () => void;
  const betaGate = new Promise<void>((r) => {
    releaseBetaFetch = r;
  });
  let selfHostChannel: "beta" | "stable" = "beta";

  const fake = createFakeExtensionApi({ firefox: false });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("/beta.json")) {
        if (holdBetaFetch) {
          holdBetaFetch = false;
          markBetaStarted();
          await betaGate;
        }
        return new Response(JSON.stringify(envBeta), { status: 200 });
      }
      if (url.startsWith("https://drive.race.example/")) {
        return new Response(
          JSON.stringify(selfHostChannel === "beta" ? envBeta : envStable),
          { status: 200 },
        );
      }
      if (url.includes("/stable.json")) {
        return new Response(JSON.stringify(envStable), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  await controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: "https://drive.race.example",
      app: "kydrive-web",
      channel: "beta",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );

  // Start a beta refresh and pause it mid-flight.
  holdBetaFetch = true;
  const staleBetaRefresh = controller.maybeRefreshOrigin(
    {
      origin: "https://drive.race.example",
      app: "kydrive-web",
      channel: "beta",
      source: "user",
    },
    true,
  );
  await betaStarted;

  // Re-enroll the origin on stable while the beta refresh is still pending!
  selfHostChannel = "stable";
  await controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: "https://drive.race.example",
      app: "kydrive-web",
      channel: "stable",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );

  // Release the stale beta refresh -> its result MUST be discarded so stable stays intact
  // and beta hashes MUST NOT appear in the installed DNR CSP rule!
  releaseBetaFetch();
  await staleBetaRefresh;

  const raceRule = fake.dnrRules.find(
    (r) => r.condition.urlFilter === "|https://drive.race.example/",
  );
  const raceCsp = raceRule?.action.responseHeaders.find(
    (h) => h.header === "Content-Security-Policy",
  )?.value;
  const betaScriptHash = Object.values(envBeta.manifest.files).find((h) =>
    envBeta.manifest.csp.includes(h),
  );
  const stableScriptHash = Object.values(envStable.manifest.files).find((h) =>
    envStable.manifest.csp.includes(h),
  );
  assert.ok(raceCsp && betaScriptHash && stableScriptHash);
  assert.equal(raceCsp.includes(betaScriptHash), false, "beta hash must be absent from DNR CSP");
  assert.equal(raceCsp.includes(stableScriptHash), true, "stable hash must be present in DNR CSP");

  await navigateChrome(fake, controller, {
    tabId: 99,
    frameId: 0,
    url: "https://drive.race.example/",
    documentId: "doc-stable-99",
  });
  const hello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.race.example",
      url: "https://drive.race.example/",
      frameId: 0,
      documentId: "doc-stable-99",
      tab: { id: 99, url: "https://drive.race.example/" },
    },
  )) as { readonly verified: boolean; readonly status?: { readonly channel: string } };
  assert.equal(hello.verified, true);
  assert.equal(hello.status?.channel, "stable");
});

test("serialized mismatch persistence preserves all records even when an earlier write is delayed", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let holdFirstWrite = true;
  let markFirstStarted!: () => void;
  const firstStarted = new Promise<void>((r) => {
    markFirstStarted = r;
  });
  let releaseFirstWrite!: () => void;
  const firstGate = new Promise<void>((r) => {
    releaseFirstWrite = r;
  });

  const fake = createFakeExtensionApi({ firefox: false });
  const origSet = fake.api.storage.local.set;
  fake.api.storage.local.set = async (items) => {
    if (holdFirstWrite && "kyverify.mismatchRecords" in items) {
      holdFirstWrite = false;
      markFirstStarted();
      await firstGate;
    }
    return origSet(items);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  await controller.init();

  // Start mismatch A (its storage write pauses at firstGate).
  const pA = controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/serial-a.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-serial-a",
      tab: { id: 100, url: "https://drive.krotri.app/" },
    },
  );
  await firstStarted;

  // Concurrently record mismatch B while A's write is still delayed.
  const pB = controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/serial-b.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-serial-b",
      tab: { id: 100, url: "https://drive.krotri.app/" },
    },
  );
  for (let i = 0; i < 4; i += 1) {
    await new Promise<void>((r) => setImmediate(r));
  }

  releaseFirstWrite();
  await Promise.all([pA, pB]);

  // Reload state into a fresh controller instance and verify BOTH records persisted!
  const reloaded = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  await reloaded.init();
  const persistedState = (await reloaded.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly mismatchRecords: readonly LocalMismatchRecord[] };
  const paths = persistedState.mismatchRecords.map((r) => r.resources[0]?.path).sort();
  assert.deepEqual(paths, ["/serial-a.js", "/serial-b.js"]);
});

test("channel change with equal-numbered beta and stable releases keeps in-flight document unverified until reload", async () => {
  const fx = await makeTestTrustFixture();
  const envBeta = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      app: "kydrive-web",
      channel: "beta",
      version: "2026.12.42-beta",
      sequence: 42,
      min_sequence: 39,
      scriptBytes: utf8ToBytes("console.log('beta-42');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const envStable = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      app: "kydrive-web",
      channel: "stable",
      version: "2026.12.42",
      sequence: 42,
      min_sequence: 39,
      scriptBytes: utf8ToBytes("console.log('stable-42');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let clockMs = 1_700_000_000_000;
  let selfHostChannel: "beta" | "stable" = "beta";
  let holdBetaRefresh = false;
  let markBetaRefreshStarted!: () => void;
  const betaRefreshStarted = new Promise<void>((r) => {
    markBetaRefreshStarted = r;
  });
  let releaseBetaRefresh!: () => void;
  const betaRefreshGate = new Promise<void>((r) => {
    releaseBetaRefresh = r;
  });

  const fake = createFakeExtensionApi({ firefox: false });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    nowMs: () => clockMs,
    fetchFn: async (url) => {
      if (url.includes("/beta.json")) {
        if (holdBetaRefresh) {
          holdBetaRefresh = false;
          markBetaRefreshStarted();
          await betaRefreshGate;
        }
        return new Response(JSON.stringify(envBeta), { status: 200 });
      }
      if (url.startsWith("https://drive.chanrace.example/")) {
        return new Response(
          JSON.stringify(selfHostChannel === "beta" ? envBeta : envStable),
          { status: 200 },
        );
      }
      if (url.includes("/stable.json")) {
        return new Response(JSON.stringify(envStable), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // Case A: channel switches beta -> stable BETWEEN onHeadersReceived and onCommitted,
  // with both channels serving equal sequence 42.
  selfHostChannel = "beta";
  await controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: "https://drive.chanrace.example",
      app: "kydrive-web",
      channel: "beta",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );

  await fake.triggerBeforeRequest({
    requestId: "req-chanrace-a",
    url: "https://drive.chanrace.example/",
    tabId: 101,
    frameId: 0,
    type: "main_frame",
  });
  await fake.triggerHeadersReceived({
    requestId: "req-chanrace-a",
    url: "https://drive.chanrace.example/",
    tabId: 101,
    frameId: 0,
    type: "main_frame",
  });

  // Switch to stable (also sequence 42) BEFORE commit runs!
  selfHostChannel = "stable";
  await controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: "https://drive.chanrace.example",
      app: "kydrive-web",
      channel: "stable",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );

  await controller.handleMainFrameCommit({
    tabId: 101,
    frameId: 0,
    url: "https://drive.chanrace.example/",
    documentId: "doc-chanrace-precommit",
  });

  const helloPreCommit = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.chanrace.example",
      url: "https://drive.chanrace.example/",
      frameId: 0,
      documentId: "doc-chanrace-precommit",
      tab: { id: 101, url: "https://drive.chanrace.example/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(helloPreCommit.verified, false, "beta-loaded doc must not verify as stable");
  assert.equal(fake.badgeByTab.get(101), "");

  // Case B: channel switches beta -> stable WHILE handleMainFrameCommit awaits maybeRefreshOrigin.
  selfHostChannel = "beta";
  await controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: "https://drive.chanrace.example",
      app: "kydrive-web",
      channel: "beta",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );

  clockMs += MANIFEST_REFRESH_INTERVAL_MS + 1000;
  holdBetaRefresh = true;
  const midCommitPromise = navigateChrome(fake, controller, {
    tabId: 102,
    frameId: 0,
    url: "https://drive.chanrace.example/",
    documentId: "doc-chanrace-midcommit",
  });
  await betaRefreshStarted;

  // Switch to stable (sequence 42) while beta commit is still suspended in maybeRefreshOrigin!
  selfHostChannel = "stable";
  await controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: "https://drive.chanrace.example",
      app: "kydrive-web",
      channel: "stable",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );

  releaseBetaRefresh();
  await midCommitPromise;

  const helloMidCommit = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.chanrace.example",
      url: "https://drive.chanrace.example/",
      frameId: 0,
      documentId: "doc-chanrace-midcommit",
      tab: { id: 102, url: "https://drive.chanrace.example/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(helloMidCommit.verified, false, "mid-commit channel switch must stay unverified");
  assert.equal(fake.badgeByTab.get(102), "");

  // Reloading after the switch under stable DNR verifies cleanly as stable.
  await navigateChrome(fake, controller, {
    tabId: 102,
    frameId: 0,
    url: "https://drive.chanrace.example/",
    documentId: "doc-chanrace-stable-reload",
  });
  const helloReload = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.chanrace.example",
      url: "https://drive.chanrace.example/",
      frameId: 0,
      documentId: "doc-chanrace-stable-reload",
      tab: { id: 102, url: "https://drive.chanrace.example/" },
    },
  )) as { readonly verified: boolean; readonly status?: { readonly channel: string } };
  assert.equal(helloReload.verified, true);
  assert.equal(helloReload.status?.channel, "stable");
  assert.equal(fake.badgeByTab.get(102), "OK");
});

test("storage write failure during refresh still syncs DNR rules on a subsequent identical refresh", async () => {
  const fx = await makeTestTrustFixture();
  const env42 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      sequence: 42,
      min_sequence: 39,
      scriptBytes: utf8ToBytes("console.log('storage-retry-42');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let serveRelease = false;
  let failFloorsSaveOnce = false;
  const fake = createFakeExtensionApi({ firefox: false });
  const origSet = fake.api.storage.local.set;
  fake.api.storage.local.set = async (items) => {
    if (failFloorsSaveOnce && "kyverify.floors" in items) {
      failFloorsSaveOnce = false;
      throw new Error("transient-storage-quota-error");
    }
    return origSet(items);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (serveRelease && url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env42), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  const enrolled = {
    origin: "https://drive.krotri.app",
    app: "kydrive-web" as const,
    channel: "stable" as const,
    source: "builtin" as const,
  };

  // First refresh fetches env42, updates in-memory accepted releases, then fails in saveFloors!
  serveRelease = true;
  failFloorsSaveOnce = true;
  await assert.rejects(
    () => controller.maybeRefreshOrigin(enrolled, true),
    /transient-storage-quota-error/,
  );

  // DNR rule is still LOCKDOWN_CSP because syncEnforcementRules was skipped when saveFloors threw.
  const lockdownRule = fake.dnrRules.find(
    (r) => r.condition.urlFilter === "|https://drive.krotri.app/",
  );
  assert.equal(
    lockdownRule?.action.responseHeaders.find((h) => h.header === "Content-Security-Policy")?.value,
    LOCKDOWN_CSP,
  );

  // Second forced refresh returns the SAME env42 (changed === false), with storage healthy ->
  // MUST STILL synchronize DNR rules so navigation verifies cleanly!
  await controller.maybeRefreshOrigin(enrolled, true);

  const syncedRule = fake.dnrRules.find(
    (r) => r.condition.urlFilter === "|https://drive.krotri.app/",
  );
  const syncedCsp = syncedRule?.action.responseHeaders.find(
    (h) => h.header === "Content-Security-Policy",
  )?.value;
  assert.ok(syncedCsp && syncedCsp !== LOCKDOWN_CSP, "DNR rule must be updated from LOCKDOWN_CSP");

  await navigateChrome(fake, controller, {
    tabId: 103,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-storage-retry-ok",
  });
  const hello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-storage-retry-ok",
      tab: { id: 103, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(hello.verified, true);
});

test("failed user origin enrollment and removal do not mutate in-memory state or leak into subsequent saves", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let failUserOriginsSaveOnce = false;
  const fake = createFakeExtensionApi({ firefox: false });
  const origSet = fake.api.storage.local.set;
  fake.api.storage.local.set = async (items) => {
    if (failUserOriginsSaveOnce && "kyverify.userOrigins" in items) {
      failUserOriginsSaveOnce = false;
      throw new Error("user-origins-storage-write-failed");
    }
    return origSet(items);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web") || url.includes("/.well-known/kyverify/")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // 1. Failing enrollment of origin A must NOT leave A in memory.
  failUserOriginsSaveOnce = true;
  await assert.rejects(
    () =>
      controller.handleMessage(
        {
          type: "kyverify:ui:enrol-origin",
          origin: "https://drive.fail-enrol.example",
          app: "kydrive-web",
          channel: "stable",
        },
        { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
      ),
    /user-origins-storage-write-failed/,
  );

  // Enrolling origin B succeeds -> ONLY B is enrolled and persisted (never A!).
  const enrolB = (await controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: "https://drive.ok-enrol.example",
      app: "kydrive-web",
      channel: "stable",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly ok: boolean };
  assert.equal(enrolB.ok, true);

  const stateAfterEnrol = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly enrolledOrigins: readonly { readonly origin: string }[] };
  const originsAfterEnrol = stateAfterEnrol.enrolledOrigins.map((o) => o.origin);
  assert.equal(originsAfterEnrol.includes("https://drive.fail-enrol.example"), false);
  assert.equal(originsAfterEnrol.includes("https://drive.ok-enrol.example"), true);

  // 2. Failing removal of origin B must NOT drop B from memory.
  failUserOriginsSaveOnce = true;
  await assert.rejects(
    () =>
      controller.handleMessage(
        {
          type: "kyverify:ui:remove-origin",
          origin: "https://drive.ok-enrol.example",
        },
        { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
      ),
    /user-origins-storage-write-failed/,
  );

  // Enrolling origin C succeeds -> BOTH B and C stay enrolled and persisted!
  const enrolC = (await controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: "https://drive.third-enrol.example",
      app: "kydrive-web",
      channel: "stable",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly ok: boolean };
  assert.equal(enrolC.ok, true);

  const stateAfterRemoveFail = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly enrolledOrigins: readonly { readonly origin: string }[] };
  const originsAfterRemoveFail = stateAfterRemoveFail.enrolledOrigins.map((o) => o.origin);
  assert.equal(originsAfterRemoveFail.includes("https://drive.ok-enrol.example"), true);
  assert.equal(originsAfterRemoveFail.includes("https://drive.third-enrol.example"), true);
});

test("rejected badge update during floor advancement never blocks DNR synchronization from excluding retired releases", async () => {
  const fx = await makeTestTrustFixture();
  const env40 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.0",
      sequence: 40,
      min_sequence: 35,
      scriptBytes: utf8ToBytes("console.log('badge-rel-40');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const env45 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.5",
      sequence: 45,
      min_sequence: 43,
      scriptBytes: utf8ToBytes("console.log('badge-rel-45');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let hostedServesNew = false;
  let rejectTab1Badge = false;
  const fake = createFakeExtensionApi({
    firefox: false,
    managedData: {
      origins: [{ origin: "https://drive.corp.example", app: "kydrive-web", channel: "stable" }],
    },
  });
  const origSetIcon = fake.api.action.setIcon;
  fake.api.action.setIcon = async (details) => {
    if (rejectTab1Badge && details.tabId === 1) {
      throw new Error("No tab with id: 1");
    }
    return origSetIcon(details);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.startsWith("https://drive.corp.example/")) {
        return new Response(JSON.stringify(env40), { status: 200 });
      }
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(hostedServesNew ? env45 : env40), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // Open verified documents on both tabs (tab 1 will reject badge updates like a closed tab).
  await navigateChrome(fake, controller, {
    tabId: 1,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-closed-tab-1",
  });
  await navigateChrome(fake, controller, {
    tabId: 2,
    frameId: 0,
    url: "https://drive.corp.example/",
    documentId: "doc-open-tab-2",
  });
  assert.equal(fake.badgeByTab.get(2), "OK");

  // Advance rollback floor to 43 while tab 1's badge update rejects.
  rejectTab1Badge = true;
  hostedServesNew = true;
  const hosted = {
    origin: "https://drive.krotri.app",
    app: "kydrive-web" as const,
    channel: "stable" as const,
    source: "builtin" as const,
  };
  await controller.maybeRefreshOrigin(hosted, true);
  // Repeat with identical releases to ensure idempotent convergence.
  await controller.maybeRefreshOrigin(hosted, true);

  // Retired release #40 must be excluded from DNR on BOTH origins, and tab 2 must still update to OLD.
  const hash40 = Object.values(env40.manifest.files).find((h) => env40.manifest.csp.includes(h));
  const hash45 = Object.values(env45.manifest.files).find((h) => env45.manifest.csp.includes(h));
  assert.ok(hash40 && hash45);

  const corpRule = fake.dnrRules.find(
    (r) => r.condition.urlFilter === "|https://drive.corp.example/",
  );
  const corpCsp = corpRule?.action.responseHeaders.find(
    (h) => h.header === "Content-Security-Policy",
  )?.value;
  assert.equal(corpCsp, LOCKDOWN_CSP, "retired sibling origin must lock down in DNR");

  const hostedRule = fake.dnrRules.find(
    (r) => r.condition.urlFilter === "|https://drive.krotri.app/",
  );
  const hostedCsp = hostedRule?.action.responseHeaders.find(
    (h) => h.header === "Content-Security-Policy",
  )?.value;
  assert.ok(hostedCsp && hostedCsp.includes(hash45) && !hostedCsp.includes(hash40));
  assert.equal(fake.badgeByTab.get(2), "OLD");
});

test("remove-origin rejects built-in and managed origins without clearing verified releases or installing LOCKDOWN_CSP", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const fake = createFakeExtensionApi({
    firefox: false,
    managedData: {
      origins: [{ origin: "https://drive.managed.example", app: "kydrive-web", channel: "stable" }],
    },
  });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web") || url.startsWith("https://drive.managed.example/")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  const removeBuiltin = (await controller.handleMessage(
    { type: "kyverify:ui:remove-origin", origin: "https://drive.krotri.app" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly ok: boolean; readonly error?: string };
  assert.equal(removeBuiltin.ok, false);
  assert.equal(removeBuiltin.error, "origin-controlled-by-builtin-or-policy");

  const removeManaged = (await controller.handleMessage(
    { type: "kyverify:ui:remove-origin", origin: "https://drive.managed.example" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly ok: boolean; readonly error?: string };
  assert.equal(removeManaged.ok, false);
  assert.equal(removeManaged.error, "origin-controlled-by-builtin-or-policy");

  for (const origin of ["https://drive.krotri.app", "https://drive.managed.example"]) {
    const rule = fake.dnrRules.find((r) => r.condition.urlFilter === `|${origin}/`);
    const csp = rule?.action.responseHeaders.find(
      (h) => h.header === "Content-Security-Policy",
    )?.value;
    assert.ok(csp && csp !== LOCKDOWN_CSP, `${origin} must retain verified DNR CSP`);
  }

  await navigateChrome(fake, controller, {
    tabId: 104,
    frameId: 0,
    url: "https://drive.managed.example/",
    documentId: "doc-managed-still-ok",
  });
  const hello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.managed.example",
      url: "https://drive.managed.example/",
      frameId: 0,
      documentId: "doc-managed-still-ok",
      tab: { id: 104, url: "https://drive.managed.example/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(hello.verified, true);
});

test("mismatch on an open v1 document after refresh accepts v2 attributes release metadata to v1", async () => {
  const fx = await makeTestTrustFixture();
  const envV1 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.1",
      sequence: 41,
      min_sequence: 35,
      scriptBytes: utf8ToBytes("console.log('rel-41');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const envV2 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.2",
      sequence: 42,
      min_sequence: 35,
      scriptBytes: utf8ToBytes("console.log('rel-42');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let serveV2 = false;
  const fake = createFakeExtensionApi({ firefox: false });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(serveV2 ? [envV2, envV1] : envV1), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // Open document loads and verifies under v1 (sequence 41).
  await navigateChrome(fake, controller, {
    tabId: 105,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-open-v1",
  });

  // Refresh accepts v2 (sequence 42) while keeping v1 above floor 35.
  serveV2 = true;
  await controller.maybeRefreshOrigin(
    {
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      channel: "stable",
      source: "builtin",
    },
    true,
  );

  // Trigger two mismatches on the still-open v1 document -> BOTH MUST attribute to v1 (41), not v2 (42)!
  await controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/evil-1.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-open-v1",
      tab: { id: 105, url: "https://drive.krotri.app/" },
    },
  );
  await controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/evil-2.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-open-v1",
      tab: { id: 105, url: "https://drive.krotri.app/" },
    },
  );

  const settings = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly mismatchRecords: readonly LocalMismatchRecord[] };
  assert.equal(settings.mismatchRecords.length, 2);
  for (const rec of settings.mismatchRecords) {
    assert.equal(rec.releaseVersion, "2026.12.1");
    assert.equal(rec.sequence, 41);
  }
});

test("Firefox coordinates refresh and header/body policy snapshots so v2 HTML is never released under v1 CSP", async () => {
  const fx = await makeTestTrustFixture();
  const htmlV1 = utf8ToBytes("<!doctype html><html><body>ff-v1</body></html>");
  const htmlV2 = utf8ToBytes("<!doctype html><html><body>ff-v2</body></html>");
  const envV1 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.1",
      sequence: 41,
      min_sequence: 35,
      htmlBytes: htmlV1,
      scriptBytes: utf8ToBytes("console.log('ff-v1-script');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const envV2 = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      version: "2026.12.2",
      sequence: 42,
      min_sequence: 35,
      htmlBytes: htmlV2,
      scriptBytes: utf8ToBytes("console.log('ff-v2-script');"),
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let clockMs = 1_700_000_000_000;
  let serveV2 = false;
  let holdV2Refresh = false;
  let markV2RefreshStarted!: () => void;
  const v2RefreshStarted = new Promise<void>((r) => {
    markV2RefreshStarted = r;
  });
  let releaseV2Refresh!: () => void;
  const v2RefreshGate = new Promise<void>((r) => {
    releaseV2Refresh = r;
  });

  const fake = createFakeExtensionApi({ firefox: true });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "151" },
    nowMs: () => clockMs,
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        if (serveV2 && holdV2Refresh) {
          holdV2Refresh = false;
          markV2RefreshStarted();
          await v2RefreshGate;
        }
        return new Response(JSON.stringify(serveV2 ? [envV2, envV1] : envV1), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // Case 1: Refresh completes BETWEEN onHeadersReceived (which emitted v1-only CSP)
  // and filter.onstop -> v2 HTML MUST NOT pass under v1's incompatible CSP!
  await fake.triggerBeforeRequest({
    requestId: "req-ff-race-1",
    url: "https://drive.krotri.app/",
    tabId: 106,
    frameId: 0,
    type: "main_frame",
  });
  const headers1 = await fake.triggerHeadersReceived({
    requestId: "req-ff-race-1",
    url: "https://drive.krotri.app/",
    tabId: 106,
    frameId: 0,
    type: "main_frame",
    responseHeaders: [],
  });
  const csp1 = headers1?.responseHeaders?.find(
    (h) => h.name.toLowerCase() === "content-security-policy",
  )?.value;
  const v2ScriptHash = Object.values(envV2.manifest.files).find((h) =>
    envV2.manifest.csp.includes(h),
  );
  assert.ok(csp1 && v2ScriptHash && !csp1.includes(v2ScriptHash), "headers1 must carry v1-only CSP");

  // Now refresh completes and accepts v2 BEFORE filter.onstop runs!
  serveV2 = true;
  await controller.maybeRefreshOrigin(
    {
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      channel: "stable",
      source: "builtin",
    },
    true,
  );

  const rec1 = fake.getFilterRecord("req-ff-race-1");
  assert.ok(rec1);
  rec1.filter.ondata?.({ data: toBufferSource(htmlV2) });
  rec1.filter.onstop?.();
  await waitForFilterDone(rec1);

  assert.equal(rec1.closed, true);
  const written1 = bytesToUtf8(rec1.chunks[0] ?? new Uint8Array(0));
  assert.ok(written1.includes(`Blocked by ${PRODUCT_NAME}`), "v2 HTML must be stubbed under v1 CSP");
  assert.equal(written1.includes("ff-v2"), false);

  const hello1 = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 106, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(hello1.verified, false);

  // Case 2: TTL-triggered refresh started at onBeforeRequest is awaited by onHeadersReceived,
  // so headers and body BOTH see v2 coherently and verify cleanly!
  // Reset back to v1 first, then advance clock past TTL and deploy v2.
  serveV2 = false;
  await controller.maybeRefreshOrigin(
    {
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      channel: "stable",
      source: "builtin",
    },
    true,
  );
  serveV2 = true;
  holdV2Refresh = true;
  clockMs += MANIFEST_REFRESH_INTERVAL_MS + 1000;

  await fake.triggerBeforeRequest({
    requestId: "req-ff-race-2",
    url: "https://drive.krotri.app/",
    tabId: 107,
    frameId: 0,
    type: "main_frame",
  });
  await v2RefreshStarted;

  const headers2Promise = fake.triggerHeadersReceived({
    requestId: "req-ff-race-2",
    url: "https://drive.krotri.app/",
    tabId: 107,
    frameId: 0,
    type: "main_frame",
    responseHeaders: [],
  });
  releaseV2Refresh();
  const headers2 = await headers2Promise;
  const csp2 = headers2?.responseHeaders?.find(
    (h) => h.name.toLowerCase() === "content-security-policy",
  )?.value;
  assert.ok(csp2 && csp2.includes(v2ScriptHash), "headers2 must include v2 script hash after refresh");

  const rec2 = fake.getFilterRecord("req-ff-race-2");
  assert.ok(rec2);
  rec2.filter.ondata?.({ data: toBufferSource(htmlV2) });
  rec2.filter.onstop?.();
  await waitForFilterDone(rec2);

  assert.equal(rec2.closed, true);
  const written2 = bytesToUtf8(rec2.chunks[0] ?? new Uint8Array(0));
  assert.equal(written2, "<!doctype html><html><body>ff-v2</body></html>");
  await controller.handleMainFrameCommit({
    tabId: 107,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });

  const hello2 = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 107, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean; readonly status?: { readonly version: string } };
  assert.equal(hello2.verified, true);
  assert.equal(hello2.status?.version, "2026.12.2");
});

test("switching an origin from beta to stable invalidates an active beta mismatch verdict and clears its badge", async () => {
  const fx = await makeTestTrustFixture();
  const envBeta = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      app: "kydrive-web",
      channel: "beta",
      version: "2026.12.1-beta",
      sequence: 41,
      min_sequence: 35,
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const envStable = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      app: "kydrive-web",
      channel: "stable",
      version: "2026.12.2",
      sequence: 42,
      min_sequence: 35,
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let selfHostChannel: "beta" | "stable" = "beta";
  const fake = createFakeExtensionApi({ firefox: false });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("/beta.json")) {
        return new Response(JSON.stringify(envBeta), { status: 200 });
      }
      if (url.startsWith("https://drive.mismatch-switch.example/")) {
        return new Response(
          JSON.stringify(selfHostChannel === "beta" ? envBeta : envStable),
          { status: 200 },
        );
      }
      if (url.includes("/stable.json")) {
        return new Response(JSON.stringify(envStable), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  await controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: "https://drive.mismatch-switch.example",
      app: "kydrive-web",
      channel: "beta",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );

  await navigateChrome(fake, controller, {
    tabId: 108,
    frameId: 0,
    url: "https://drive.mismatch-switch.example/",
    documentId: "doc-beta-mismatch",
  });

  // Trigger a mismatch on the beta document -> sets red "!" badge and beta mismatch verdict.
  await controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/beta-bad.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.mismatch-switch.example",
      url: "https://drive.mismatch-switch.example/",
      frameId: 0,
      documentId: "doc-beta-mismatch",
      tab: { id: 108, url: "https://drive.mismatch-switch.example/" },
    },
  );
  assert.equal(fake.badgeByTab.get(108), "!");

  // Switch the origin from beta -> stable -> MUST invalidate the beta mismatch verdict and clear badge!
  selfHostChannel = "stable";
  await controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: "https://drive.mismatch-switch.example",
      app: "kydrive-web",
      channel: "stable",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );
  assert.equal(fake.badgeByTab.get(108), "");

  // A subsequent mismatch on a new stable document must attribute to stable (42), never beta (41).
  await navigateChrome(fake, controller, {
    tabId: 108,
    frameId: 0,
    url: "https://drive.mismatch-switch.example/",
    documentId: "doc-stable-after",
  });
  await controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/stable-bad.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.mismatch-switch.example",
      url: "https://drive.mismatch-switch.example/",
      frameId: 0,
      documentId: "doc-stable-after",
      tab: { id: 108, url: "https://drive.mismatch-switch.example/" },
    },
  );

  const settings = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly mismatchRecords: readonly LocalMismatchRecord[] };
  assert.equal(settings.mismatchRecords[0]?.channel, "stable");
  assert.equal(settings.mismatchRecords[0]?.sequence, 42);
});

test("concurrent origin enrollments serialize content-script registration without overlapping unregisters", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let holdUnregisterOnce = false;
  let markUnregisterStarted!: () => void;
  const unregisterStarted = new Promise<void>((r) => {
    markUnregisterStarted = r;
  });
  let releaseUnregister!: () => void;
  const unregisterGate = new Promise<void>((r) => {
    releaseUnregister = r;
  });

  const fake = createFakeExtensionApi({ firefox: false });
  let scriptPresent = false;
  const origRegister = fake.api.scripting!.registerContentScripts;
  const origUnregister = fake.api.scripting!.unregisterContentScripts;
  fake.api.scripting!.registerContentScripts = async (scripts) => {
    await origRegister(scripts);
    scriptPresent = true;
  };
  fake.api.scripting!.unregisterContentScripts = async (filter) => {
    if (!scriptPresent) {
      throw new Error("Nonexistent script ID: overlapping unregister");
    }
    if (holdUnregisterOnce) {
      holdUnregisterOnce = false;
      markUnregisterStarted();
      await unregisterGate;
    }
    await origUnregister(filter);
    scriptPresent = false;
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web") || url.includes("/.well-known/kyverify/")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // Start enrolling origin A and hold its content-script unregister mid-flight.
  holdUnregisterOnce = true;
  const pA = controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: "https://drive.concurrent-a.example",
      app: "kydrive-web",
      channel: "stable",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );
  await unregisterStarted;

  // Concurrently enroll origin B while A's content-script sync is in flight!
  const pB = controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: "https://drive.concurrent-b.example",
      app: "kydrive-web",
      channel: "stable",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );

  releaseUnregister();
  const [resA, resB] = (await Promise.all([pA, pB])) as [
    { readonly ok: boolean },
    { readonly ok: boolean },
  ];
  assert.equal(resA.ok, true);
  assert.equal(resB.ok, true);

  const matches = fake.getRegisteredScripts()[0]?.matches ?? [];
  assert.equal(matches.includes("https://drive.concurrent-a.example/*"), true);
  assert.equal(matches.includes("https://drive.concurrent-b.example/*"), true);
});

test("Firefox requires a matching navigation commit before publishing verification and discards pending results on error", async () => {
  const fx = await makeTestTrustFixture();
  const goodHtml = utf8ToBytes("<!doctype html><html><body>ff-commit-gate</body></html>");
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      sequence: 42,
      min_sequence: 39,
      htmlBytes: goodHtml,
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const fake = createFakeExtensionApi({ firefox: true });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "151" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // 1. Body verification succeeds WITHOUT a commit (e.g. Content-Disposition: attachment download):
  // badge and page authorization MUST remain unverified!
  await fake.triggerBeforeRequest({
    requestId: "req-ff-download",
    url: "https://drive.krotri.app/",
    tabId: 110,
    frameId: 0,
    type: "main_frame",
  });
  const dlRec = fake.getFilterRecord("req-ff-download");
  assert.ok(dlRec);
  dlRec.filter.ondata?.({ data: toBufferSource(goodHtml) });
  dlRec.filter.onstop?.();
  await waitForFilterDone(dlRec);

  assert.equal(fake.badgeByTab.get(110), "");
  const dlHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 110, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(dlHello.verified, false);

  // Navigation error discards the pending body verification so a subsequent commit cannot reuse it.
  await controller.handleMainFrameError({
    tabId: 110,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });
  await controller.handleMainFrameCommit({
    tabId: 110,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });
  const afterErrorHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 110, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(afterErrorHello.verified, false);
  assert.equal(fake.badgeByTab.get(110), "");

  // 2. Order A (onstop BEFORE onCommitted): unverified before commit, verified after commit.
  await fake.triggerBeforeRequest({
    requestId: "req-ff-order-a",
    url: "https://drive.krotri.app/",
    tabId: 111,
    frameId: 0,
    type: "main_frame",
  });
  const recA = fake.getFilterRecord("req-ff-order-a");
  assert.ok(recA);
  recA.filter.ondata?.({ data: toBufferSource(goodHtml) });
  recA.filter.onstop?.();
  await waitForFilterDone(recA);
  assert.equal(fake.badgeByTab.get(111), "");

  await controller.handleMainFrameCommit({
    tabId: 111,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });
  assert.equal(fake.badgeByTab.get(111), "OK");
  const helloA = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 111, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(helloA.verified, true);

  // 3. Order B (onCommitted BEFORE onstop): unverified before onstop, verified after onstop.
  await fake.triggerBeforeRequest({
    requestId: "req-ff-order-b",
    url: "https://drive.krotri.app/",
    tabId: 112,
    frameId: 0,
    type: "main_frame",
  });
  const recB = fake.getFilterRecord("req-ff-order-b");
  assert.ok(recB);
  recB.filter.ondata?.({ data: toBufferSource(goodHtml) });

  await controller.handleMainFrameCommit({
    tabId: 112,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });
  assert.equal(fake.badgeByTab.get(112), "");

  recB.filter.onstop?.();
  await waitForFilterDone(recB);
  assert.equal(fake.badgeByTab.get(112), "OK");
  const helloB = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 112, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(helloB.verified, true);
});

test("Chrome clears previous green badge immediately on navigation commit before manifest refresh completes or fails", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let clockMs = 1_700_000_000_000;
  let holdRefreshOnce = false;
  let markRefreshStarted!: () => void;
  const refreshStarted = new Promise<void>((r) => {
    markRefreshStarted = r;
  });
  let releaseRefresh!: () => void;
  const refreshGate = new Promise<void>((r) => {
    releaseRefresh = r;
  });

  const fake = createFakeExtensionApi({ firefox: false });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    nowMs: () => clockMs,
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        if (holdRefreshOnce) {
          holdRefreshOnce = false;
          markRefreshStarted();
          await refreshGate;
        }
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // 1. Start with a verified green tab.
  await navigateChrome(fake, controller, {
    tabId: 113,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-green-before-unlisted",
  });
  assert.equal(fake.badgeByTab.get(113), "OK");

  // 2. Commit an unlisted document while TTL refresh is paused -> badge MUST clear BEFORE refresh finishes!
  clockMs += MANIFEST_REFRESH_INTERVAL_MS + 1000;
  holdRefreshOnce = true;
  const unlistedNav = navigateChrome(fake, controller, {
    tabId: 113,
    frameId: 0,
    url: "https://drive.krotri.app/unlisted-injected.html",
    documentId: "doc-unlisted-pending",
  });
  await refreshStarted;

  assert.equal(fake.badgeByTab.get(113), "", "previous green badge must clear before refresh finishes");
  const midHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/unlisted-injected.html",
      frameId: 0,
      documentId: "doc-unlisted-pending",
      tab: { id: 113, url: "https://drive.krotri.app/unlisted-injected.html" },
    },
  )) as { readonly verified: boolean };
  assert.equal(midHello.verified, false);

  // Release refresh -> unlisted document finishes as mismatch ("!").
  releaseRefresh();
  await unlistedNav;
  assert.equal(fake.badgeByTab.get(113), "!");
});

test("Chrome clears a retained OK badge on navigation commit before fresh-worker initialization settles", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  let markInitFetchStarted!: () => void;
  const initFetchStarted = new Promise<void>((r) => {
    markInitFetchStarted = r;
  });
  let releaseInitFetch!: () => void;
  const initFetchGate = new Promise<void>((r) => {
    releaseInitFetch = r;
  });
  let pausedOnce = false;

  const fake = createFakeExtensionApi({ firefox: false });
  // Simulate a retained green "OK" badge left on the tab from before a service-worker restart.
  fake.badgeByTab.set(114, "OK");

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        if (!pausedOnce) {
          pausedOnce = true;
          markInitFetchStarted();
          await initFetchGate;
        }
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();

  // Start navigation commit on a fresh uninitialized controller -> badge MUST clear BEFORE init() finishes!
  const commitPromise = controller.handleMainFrameCommit({
    tabId: 114,
    frameId: 0,
    url: "https://drive.krotri.app/unlisted-after-restart.html",
    documentId: "doc-restart-commit",
  });
  await initFetchStarted;

  assert.equal(
    fake.badgeByTab.get(114),
    "",
    "retained OK badge must be cleared before awaiting init()",
  );

  releaseInitFetch();
  await commitPromise;
  assert.equal(fake.badgeByTab.get(114), "");
});

test("Firefox closes filter with blocked stub and records mismatch if SHA-384 digest rejects", async () => {
  const fx = await makeTestTrustFixture();
  const goodHtml = utf8ToBytes("<!doctype html><html><body>ff-digest-reject</body></html>");
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      sequence: 42,
      min_sequence: 39,
      htmlBytes: goodHtml,
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const fake = createFakeExtensionApi({ firefox: true });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "151" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  const origDigest = globalThis.crypto.subtle.digest.bind(globalThis.crypto.subtle);
  globalThis.crypto.subtle.digest = (async (alg: AlgorithmIdentifier, data: BufferSource) => {
    if (alg === "SHA-384") {
      throw new Error("simulated-webcrypto-digest-failure");
    }
    return origDigest(alg, data);
  }) as typeof globalThis.crypto.subtle.digest;

  try {
    await fake.triggerBeforeRequest({
      requestId: "req-ff-digest-fail",
      url: "https://drive.krotri.app/",
      tabId: 115,
      frameId: 0,
      type: "main_frame",
    });
    const rec = fake.getFilterRecord("req-ff-digest-fail");
    assert.ok(rec);
    rec.filter.ondata?.({ data: toBufferSource(goodHtml) });
    rec.filter.onstop?.();
    await waitForFilterDone(rec);

    assert.equal(rec.closed, true, "filter must close instead of stalling on digest error");
    const written = bytesToUtf8(rec.chunks[0] ?? new Uint8Array(0));
    assert.ok(written.includes(`Blocked by ${PRODUCT_NAME}`));
    assert.equal(written.includes("ff-digest-reject"), false);
    assert.equal(fake.badgeByTab.get(115), "!");
  } finally {
    globalThis.crypto.subtle.digest = origDigest;
  }
});

test("delayed navigation error for aborted navigation A does not discard newer navigation B state on Chrome or Firefox", async () => {
  const fx = await makeTestTrustFixture();
  const goodHtml = utf8ToBytes("<!doctype html><html><body>nav-b-valid</body></html>");
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({
      sequence: 42,
      min_sequence: 39,
      htmlBytes: goodHtml,
    }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  // 1. Chrome: Navigation A starts, Navigation B starts on the same tab, THEN A's delayed error arrives ->
  // B's pending DNR policy MUST survive and B MUST verify cleanly!
  const fakeChrome = createFakeExtensionApi({ firefox: false });
  const chromeCtrl = new KyVerifyController(fakeChrome.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  chromeCtrl.registerListeners();
  await chromeCtrl.init();

  await fakeChrome.triggerBeforeRequest({
    requestId: "req-chrome-nav-a",
    url: "https://drive.krotri.app/aborted-a",
    tabId: 116,
    frameId: 0,
    type: "main_frame",
  });
  await fakeChrome.triggerBeforeRequest({
    requestId: "req-chrome-nav-b",
    url: "https://drive.krotri.app/",
    tabId: 116,
    frameId: 0,
    type: "main_frame",
  });
  await fakeChrome.triggerHeadersReceived({
    requestId: "req-chrome-nav-b",
    url: "https://drive.krotri.app/",
    tabId: 116,
    frameId: 0,
    type: "main_frame",
  });

  // Delayed error for aborted Navigation A arrives AFTER B has started!
  await chromeCtrl.handleMainFrameError({
    tabId: 116,
    frameId: 0,
    url: "https://drive.krotri.app/aborted-a",
  });

  await chromeCtrl.handleMainFrameCommit({
    tabId: 116,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-chrome-nav-b",
  });
  const chromeHello = (await chromeCtrl.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-chrome-nav-b",
      tab: { id: 116, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(chromeHello.verified, true);
  assert.equal(fakeChrome.badgeByTab.get(116), "OK");

  // 2. Firefox: Navigation A starts, Navigation B starts on the same tab, THEN A's delayed error arrives ->
  // B's pending filter/commit tracking MUST survive and B MUST verify cleanly!
  const fakeFf = createFakeExtensionApi({ firefox: true });
  const ffCtrl = new KyVerifyController(fakeFf.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "151" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  ffCtrl.registerListeners();
  await ffCtrl.init();

  await fakeFf.triggerBeforeRequest({
    requestId: "req-ff-nav-a",
    url: "https://drive.krotri.app/aborted-a",
    tabId: 117,
    frameId: 0,
    type: "main_frame",
  });
  await fakeFf.triggerBeforeRequest({
    requestId: "req-ff-nav-b",
    url: "https://drive.krotri.app/",
    tabId: 117,
    frameId: 0,
    type: "main_frame",
  });

  // Delayed error for aborted Navigation A arrives AFTER B started!
  await ffCtrl.handleMainFrameError({
    tabId: 117,
    frameId: 0,
    url: "https://drive.krotri.app/aborted-a",
  });

  const recB = fakeFf.getFilterRecord("req-ff-nav-b");
  assert.ok(recB);
  recB.filter.ondata?.({ data: toBufferSource(goodHtml) });
  recB.filter.onstop?.();
  await waitForFilterDone(recB);

  await ffCtrl.handleMainFrameCommit({
    tabId: 117,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });
  const ffHello = (await ffCtrl.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 117, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(ffHello.verified, true);
  assert.equal(fakeFf.badgeByTab.get(117), "OK");

  // 3. Same-URL repeated navigation on Chrome: Nav A starts for "/", Nav B starts for the SAME "/",
  // then A's delayed error for "/" arrives -> B MUST survive and verify cleanly!
  await fakeChrome.triggerBeforeRequest({
    requestId: "req-chrome-same-a",
    url: "https://drive.krotri.app/",
    tabId: 118,
    frameId: 0,
    type: "main_frame",
  });
  await fakeChrome.triggerBeforeRequest({
    requestId: "req-chrome-same-b",
    url: "https://drive.krotri.app/",
    tabId: 118,
    frameId: 0,
    type: "main_frame",
  });
  await fakeChrome.triggerHeadersReceived({
    requestId: "req-chrome-same-b",
    url: "https://drive.krotri.app/",
    tabId: 118,
    frameId: 0,
    type: "main_frame",
  });
  await chromeCtrl.handleMainFrameError({
    tabId: 118,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });
  await chromeCtrl.handleMainFrameCommit({
    tabId: 118,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-chrome-same-b",
  });
  const chromeSameHello = (await chromeCtrl.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-chrome-same-b",
      tab: { id: 118, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(chromeSameHello.verified, true);
  assert.equal(fakeChrome.badgeByTab.get(118), "OK");

  // 4. Same-URL repeated navigation on Firefox: Nav A starts for "/", Nav B starts for the SAME "/",
  // then A's delayed URL-only error for "/" arrives -> B MUST survive and verify cleanly!
  await fakeFf.triggerBeforeRequest({
    requestId: "req-ff-same-a",
    url: "https://drive.krotri.app/",
    tabId: 119,
    frameId: 0,
    type: "main_frame",
  });
  await fakeFf.triggerBeforeRequest({
    requestId: "req-ff-same-b",
    url: "https://drive.krotri.app/",
    tabId: 119,
    frameId: 0,
    type: "main_frame",
  });
  await ffCtrl.handleMainFrameError({
    tabId: 119,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });
  const recSameB = fakeFf.getFilterRecord("req-ff-same-b");
  assert.ok(recSameB);
  recSameB.filter.ondata?.({ data: toBufferSource(goodHtml) });
  recSameB.filter.onstop?.();
  await waitForFilterDone(recSameB);
  await ffCtrl.handleMainFrameCommit({
    tabId: 119,
    frameId: 0,
    url: "https://drive.krotri.app/",
  });
  const ffSameHello = (await ffCtrl.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      tab: { id: 119, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(ffSameHello.verified, true);
  assert.equal(fakeFf.badgeByTab.get(119), "OK");

  // 5. Delayed onHeadersReceived for superseded navigation A must not overwrite navigation B's policy!
  await fakeChrome.triggerBeforeRequest({
    requestId: "req-chrome-stale-hdr-a",
    url: "https://drive.krotri.app/old-a",
    tabId: 120,
    frameId: 0,
    type: "main_frame",
  });
  await fakeChrome.triggerBeforeRequest({
    requestId: "req-chrome-stale-hdr-b",
    url: "https://drive.krotri.app/",
    tabId: 120,
    frameId: 0,
    type: "main_frame",
  });
  await fakeChrome.triggerHeadersReceived({
    requestId: "req-chrome-stale-hdr-b",
    url: "https://drive.krotri.app/",
    tabId: 120,
    frameId: 0,
    type: "main_frame",
  });
  // Delayed headers for superseded navigation A arrive AFTER B's headers!
  await fakeChrome.triggerHeadersReceived({
    requestId: "req-chrome-stale-hdr-a",
    url: "https://drive.krotri.app/old-a",
    tabId: 120,
    frameId: 0,
    type: "main_frame",
  });
  await chromeCtrl.handleMainFrameCommit({
    tabId: 120,
    frameId: 0,
    url: "https://drive.krotri.app/",
    documentId: "doc-chrome-stale-hdr-b",
  });
  const staleHdrHello = (await chromeCtrl.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-chrome-stale-hdr-b",
      tab: { id: 120, url: "https://drive.krotri.app/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(staleHdrHello.verified, true);
  assert.equal(fakeChrome.badgeByTab.get(120), "OK");
});

test("remembered decline awaiting preference save never overwrites a concurrent completed send", async () => {
  const fx = await makeTestTrustFixture();
  const env = await signTestReleaseEnvelope({
    manifest: await makeTestManifest({ sequence: 42, min_sequence: 39 }),
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const reportKp = await deriveX25519KeyPair(new Uint8Array(32).fill(0x5a));

  let holdNeverPrefOnce = false;
  let markPrefStarted!: () => void;
  const prefStarted = new Promise<void>((r) => {
    markPrefStarted = r;
  });
  let releaseNeverPref!: () => void;
  const neverPrefGate = new Promise<void>((r) => {
    releaseNeverPref = r;
  });

  const fake = createFakeExtensionApi({ firefox: false });
  const origSet = fake.api.storage.local.set;
  fake.api.storage.local.set = async (items) => {
    if (holdNeverPrefOnce && items["kyverify.zentriPreference"] === "never") {
      holdNeverPrefOnce = false;
      markPrefStarted();
      await neverPrefGate;
    }
    return origSet(items);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    reportPins: {
      endpointUrl: "https://reports.krotri.app/v1/report",
      primaryKey: { keyId: "test-key", publicKeyBase64: bytesToBase64(reportKp.publicKey) },
      backupKey: null,
      spkiSha256Pins: [],
    },
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url === "https://reports.krotri.app/v1/report") {
        return new Response("", { status: 202 });
      }
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  await controller.init();

  await controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/race-send.js" },
    {
      id: "ext-test-id",
      origin: "https://drive.krotri.app",
      url: "https://drive.krotri.app/",
      frameId: 0,
      documentId: "doc-decline-send-race",
      tab: { id: 121, url: "https://drive.krotri.app/" },
    },
  );
  const initial = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly mismatchRecords: readonly LocalMismatchRecord[] };
  const recordId = initial.mismatchRecords[0]?.id;
  assert.ok(recordId);

  // Start remembered decline and pause it while saving preference="never".
  holdNeverPrefOnce = true;
  const declinePromise = controller.handleMessage(
    { type: "kyverify:ui:respond-zentri-report", id: recordId, action: "decline", remember: true },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  );
  await prefStarted;

  // Concurrently send from another mismatch tab -> succeeds and marks record "sent"!
  const sendRes = (await controller.handleMessage(
    { type: "kyverify:ui:respond-zentri-report", id: recordId, action: "send", remember: false },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as { readonly ok: boolean; readonly status: string };
  assert.equal(sendRes.ok, true);
  assert.equal(sendRes.status, "sent");

  // Resume remembered decline -> MUST NOT overwrite "sent" with "declined"!
  releaseNeverPref();
  const declineRes = (await declinePromise) as {
    readonly ok: boolean;
    readonly error?: string;
    readonly status?: string;
  };
  assert.equal(declineRes.ok, false);
  assert.equal(declineRes.error, "already-dispatched");
  assert.equal(declineRes.status, "sent");

  const finalState = (await controller.handleMessage(
    { type: "kyverify:ui:get-mismatch", id: recordId },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/mismatch.html" },
  )) as { readonly record: LocalMismatchRecord | null };
  assert.equal(finalState.record?.zentriStatus, "sent");
});

test("managed self-hosted origin without host permission shows permission-missing (never verified) until granted", async () => {
  const fx = await makeTestTrustFixture();
  const manifest = await makeTestManifest({ sequence: 42, min_sequence: 39 });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const managedOrigin = "https://managed.corp.example";
  const fake = createFakeExtensionApi({
    firefox: false,
    managedData: {
      origins: [{ origin: managedOrigin, app: "kydrive-web", channel: "stable" }],
    },
    grantedOrigins: [],
    activeTab: { id: 10, url: `${managedOrigin}/` },
  });

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // Without host permission, neither a DNR rule nor a content script is installed for managedOrigin.
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${managedOrigin}/`),
    false,
  );
  assert.equal(
    fake.getRegisteredScripts().some((s) => s.matches.includes(`${managedOrigin}/*`)),
    false,
  );

  // Even if webRequest events somehow fire AND main_frame commits, verdict MUST be permission-missing.
  await navigateChrome(fake, controller, {
    tabId: 10,
    frameId: 0,
    url: `${managedOrigin}/`,
    documentId: "doc-managed-ungranted",
  });

  assert.equal(fake.badgeByTab.get(10), "PERM");
  assert.match(fake.titleByTab.get(10) ?? "", /Can't verify/i);

  const popup = (await controller.handleMessage(
    { type: "kyverify:ui:get-popup-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/popup.html" },
  )) as {
    readonly ok: boolean;
    readonly hostPermissionGranted: boolean;
    readonly verdict: { readonly kind: string } | null;
  };
  assert.equal(popup.ok, true);
  assert.equal(popup.hostPermissionGranted, false);
  assert.equal(popup.verdict?.kind, "permission-missing");

  const settings = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as {
    readonly enrolledOrigins: ReadonlyArray<{
      readonly origin: string;
      readonly hostPermissionGranted: boolean;
    }>;
  };
  const managedEntry = settings.enrolledOrigins.find((o) => o.origin === managedOrigin);
  assert.equal(managedEntry?.hostPermissionGranted, false);

  const helloBefore = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: managedOrigin,
      url: `${managedOrigin}/`,
      frameId: 0,
      documentId: "doc-managed-ungranted",
      tab: { id: 10, url: `${managedOrigin}/` },
    },
  )) as { readonly ok: boolean; readonly verified?: boolean };
  assert.equal(helloBefore.ok, false);
  assert.notEqual(helloBefore.verified, true);

  // Now grant host permission for that exact origin -> DNR + content script install;
  // open tab resets to unknown (must reload), and reloaded navigation verifies!
  fake.grantOriginPermission(managedOrigin);
  await controller.handlePermissionsAdded();

  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${managedOrigin}/`),
    true,
  );
  assert.equal(
    fake.getRegisteredScripts().some((s) => s.matches.includes(`${managedOrigin}/*`)),
    true,
  );
  assert.equal(fake.badgeByTab.get(10), "");

  await navigateChrome(fake, controller, {
    tabId: 10,
    frameId: 0,
    url: `${managedOrigin}/`,
    documentId: "doc-managed-granted",
  });
  assert.equal(fake.badgeByTab.get(10), "OK");

  const helloAfter = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: managedOrigin,
      url: `${managedOrigin}/`,
      frameId: 0,
      documentId: "doc-managed-granted",
      tab: { id: 10, url: `${managedOrigin}/` },
    },
  )) as { readonly ok: boolean; readonly verified?: boolean };
  assert.equal(helloAfter.ok, true);
  assert.equal(helloAfter.verified, true);
});

test("revoking host permission on a verified user-enrolled origin removes enrollment, DNR rules, content script, and disconnects ports", async () => {
  const fx = await makeTestTrustFixture();
  const manifest = await makeTestManifest({ sequence: 42, min_sequence: 39 });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const selfHostedOrigin = "https://drive.selfhosted.example";
  const fake = createFakeExtensionApi({
    firefox: false,
    grantedOrigins: [],
    activeTab: { id: 20, url: `${selfHostedOrigin}/` },
  });

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // Attempting to enrol WITHOUT host permission fails closed.
  const deniedRes = (await controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: selfHostedOrigin,
      app: "kydrive-web",
      channel: "stable",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/popup.html" },
  )) as { readonly ok: boolean; readonly error?: string };
  assert.equal(deniedRes.ok, false);
  assert.equal(deniedRes.error, "host-permission-not-granted");

  // Grant host permission and enrol -> verifies cleanly.
  fake.grantOriginPermission(selfHostedOrigin);
  const enrolRes = (await controller.handleMessage(
    {
      type: "kyverify:ui:enrol-origin",
      origin: selfHostedOrigin,
      app: "kydrive-web",
      channel: "stable",
    },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/popup.html" },
  )) as { readonly ok: boolean };
  assert.equal(enrolRes.ok, true);
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${selfHostedOrigin}/`),
    true,
  );
  assert.equal(
    fake.getRegisteredScripts().some((s) => s.matches.includes(`${selfHostedOrigin}/*`)),
    true,
  );

  await navigateChrome(fake, controller, {
    tabId: 20,
    frameId: 0,
    url: `${selfHostedOrigin}/`,
    documentId: "doc-self-1",
  });
  assert.equal(fake.badgeByTab.get(20), "OK");

  // Connect a verified page bridge port and verify get-status works.
  let portDisconnected = false;
  let portMsgListener: ((msg: unknown) => void) | null = null;
  let portDisconnectListener: (() => void) | null = null;
  const posted: unknown[] = [];
  fake.triggerPortConnect({
    name: "kyverify-page-bridge",
    sender: {
      id: "ext-test-id",
      origin: selfHostedOrigin,
      url: `${selfHostedOrigin}/`,
      frameId: 0,
      documentId: "doc-self-1",
      tab: { id: 20, url: `${selfHostedOrigin}/` },
    },
    postMessage: (m: unknown) => posted.push(m),
    disconnect: () => {
      portDisconnected = true;
      portDisconnectListener?.();
    },
    onMessage: {
      addListener: (cb: (msg: unknown) => void) => {
        portMsgListener = cb;
      },
      removeListener: () => {},
    },
    onDisconnect: {
      addListener: (cb: () => void) => {
        portDisconnectListener = cb;
      },
    },
  });
  assert.equal(portDisconnected, false);
  (portMsgListener as ((msg: unknown) => void) | null)?.({ id: "req-1", verb: "get-status" });
  assert.equal(posted.length, 1);

  // Revoke host permission -> port disconnects, enrollment + DNR + content script removed,
  // open tab flips immediately from "OK" to "PERM" ("permission-missing").
  fake.revokeOriginPermission(selfHostedOrigin);
  await controller.handlePermissionsRemoved();

  assert.equal(portDisconnected, true);
  assert.deepEqual(fake.localData["kyverify.userOrigins"], []);
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${selfHostedOrigin}/`),
    false,
  );
  assert.equal(
    fake.getRegisteredScripts().some((s) => s.matches.includes(`${selfHostedOrigin}/*`)),
    false,
  );
  assert.equal(fake.badgeByTab.get(20), "PERM");
  assert.match(fake.titleByTab.get(20) ?? "", /Can't verify/i);

  const popupAfterRevoke = (await controller.handleMessage(
    { type: "kyverify:ui:get-popup-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/popup.html" },
  )) as {
    readonly enrolled: unknown;
    readonly hostPermissionGranted: boolean;
    readonly verdict: { readonly kind: string } | null;
  };
  assert.equal(popupAfterRevoke.enrolled, null);
  assert.equal(popupAfterRevoke.hostPermissionGranted, false);
  assert.equal(popupAfterRevoke.verdict?.kind, "permission-missing");

  const helloAfterRevoke = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: selfHostedOrigin,
      url: `${selfHostedOrigin}/`,
      frameId: 0,
      documentId: "doc-self-1",
      tab: { id: 20, url: `${selfHostedOrigin}/` },
    },
  )) as { readonly ok: boolean; readonly verified?: boolean };
  assert.equal(helloAfterRevoke.ok, false);
  assert.notEqual(helloAfterRevoke.verified, true);
});

test("user enrollment whose host permission was revoked offline is pruned on startup init()", async () => {
  const fx = await makeTestTrustFixture();
  const manifest = await makeTestManifest({ sequence: 42, min_sequence: 39 });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const staleOrigin = "https://revoked-offline.example";
  const fake = createFakeExtensionApi({
    firefox: false,
    initialLocalData: {
      "kyverify.userOrigins": [
        { origin: staleOrigin, app: "kydrive-web", channel: "stable", source: "user" },
      ],
    },
    grantedOrigins: [],
  });

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  await controller.init();

  assert.deepEqual(fake.localData["kyverify.userOrigins"], []);
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${staleOrigin}/`),
    false,
  );
  assert.equal(
    fake.getRegisteredScripts().some((s) => s.matches.includes(`${staleOrigin}/*`)),
    false,
  );
});

test("Firefox skips StreamFilter and shows permission-missing when host permission is absent or revoked", async () => {
  const fx = await makeTestTrustFixture();
  const indexHtml = "<!doctype html><title>KyDrive</title>";
  const manifest = await makeTestManifest({
    sequence: 42,
    min_sequence: 39,
    htmlBytes: utf8ToBytes(indexHtml),
  });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const managedOrigin = "https://ff-managed.corp.example";
  const fake = createFakeExtensionApi({
    firefox: true,
    managedData: {
      origins: [{ origin: managedOrigin, app: "kydrive-web", channel: "stable" }],
    },
    grantedOrigins: [],
    activeTab: { id: 30, url: `${managedOrigin}/` },
  });

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "136" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // Ungranted managed origin: no StreamFilter attached, commit sets permission-missing.
  await fake.triggerBeforeRequest({
    requestId: "ff-ungranted-1",
    url: `${managedOrigin}/`,
    tabId: 30,
    frameId: 0,
    type: "main_frame",
  });
  assert.equal(fake.getFilterRecord("ff-ungranted-1"), undefined);

  await controller.handleMainFrameCommit({
    tabId: 30,
    frameId: 0,
    url: `${managedOrigin}/`,
  });
  assert.equal(fake.badgeByTab.get(30), "PERM");

  // Grant permission -> next Firefox request attaches filter and verifies.
  fake.grantOriginPermission(managedOrigin);
  await controller.handlePermissionsAdded();

  await fake.triggerBeforeRequest({
    requestId: "ff-granted-1",
    url: `${managedOrigin}/`,
    tabId: 30,
    frameId: 0,
    type: "main_frame",
  });
  const rec = fake.getFilterRecord("ff-granted-1");
  assert.ok(rec);
  const bytes = utf8ToBytes(indexHtml);
  rec.filter.ondata?.({ data: bytes.buffer as ArrayBuffer });
  rec.filter.onstop?.();
  await waitForFilterDone(rec);
  await controller.handleMainFrameCommit({
    tabId: 30,
    frameId: 0,
    url: `${managedOrigin}/`,
  });
  assert.equal(fake.badgeByTab.get(30), "OK");

  // Revoke permission -> immediately flips to permission-missing and removes content script.
  fake.revokeOriginPermission(managedOrigin);
  await controller.handlePermissionsRemoved();
  assert.equal(fake.badgeByTab.get(30), "PERM");
  assert.equal(
    fake.getRegisteredScripts().some((s) => s.matches.includes(`${managedOrigin}/*`)),
    false,
  );
});

test("web pages and content scripts cannot trigger enrollment, removal, or wildcard origin requests", async () => {
  const fx = await makeTestTrustFixture();
  const fake = createFakeExtensionApi({
    firefox: false,
    grantedOrigins: ["https://evil.selfhosted.example"],
  });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async () => new Response("", { status: 404 }),
  });
  await controller.init();

  const pageSenders = [
    {
      id: "ext-test-id",
      url: "https://evil.selfhosted.example/",
      origin: "https://evil.selfhosted.example",
      frameId: 0,
      tab: { id: 40, url: "https://evil.selfhosted.example/" },
    },
    {
      id: "other-extension-id",
      url: "chrome-extension://other-extension-id/ui/popup.html",
    },
    {
      url: "https://evil.selfhosted.example/",
    },
  ];

  for (const sender of pageSenders) {
    const res1 = (await controller.handleMessage(
      {
        type: "kyverify:ui:enrol-origin",
        origin: "https://evil.selfhosted.example",
        app: "kydrive-web",
        channel: "stable",
      },
      sender,
    )) as { readonly ok: boolean; readonly error?: string };
    assert.equal(res1.ok, false);
    assert.equal(res1.error, "forbidden");

    const res2 = (await controller.handleMessage(
      {
        type: "kyverify:ui:recheck-origin-permission",
        origin: "https://evil.selfhosted.example",
      },
      sender,
    )) as { readonly ok: boolean; readonly error?: string };
    assert.equal(res2.ok, false);
    assert.equal(res2.error, "forbidden");
  }

  // Even from extension UI, wildcard / <all_urls> origins MUST be rejected.
  for (const wildcard of ["<all_urls>", "https://*/*", "https://*", "https://*.example.com"]) {
    const res = (await controller.handleMessage(
      {
        type: "kyverify:ui:enrol-origin",
        origin: wildcard,
        app: "kydrive-web",
        channel: "stable",
      },
      { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
    )) as { readonly ok: boolean; readonly error?: string };
    assert.equal(res.ok, false);
    assert.equal(res.error, "origin-must-be-https");
  }

  assert.equal(fake.localData["kyverify.userOrigins"], undefined);
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === "|https://evil.selfhosted.example/"),
    false,
  );
});

test("remove-origin revokes optional host permission only when no other enrolled origin shares the host", async () => {
  const fx = await makeTestTrustFixture();
  const portA = "https://shared.selfhosted.example:8443";
  const portB = "https://shared.selfhosted.example:9443";
  const fake = createFakeExtensionApi({
    firefox: false,
    grantedOrigins: [portA],
  });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async () => new Response("", { status: 404 }),
  });
  await controller.init();

  const uiSender = { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" };
  assert.equal(
    (
      (await controller.handleMessage(
        { type: "kyverify:ui:enrol-origin", origin: portA, app: "kydrive-web", channel: "stable" },
        uiSender,
      )) as { readonly ok: boolean }
    ).ok,
    true,
  );
  assert.equal(
    (
      (await controller.handleMessage(
        { type: "kyverify:ui:enrol-origin", origin: portB, app: "kypost-web", channel: "stable" },
        uiSender,
      )) as { readonly ok: boolean }
    ).ok,
    true,
  );

  // Removing portA keeps host permission because portB still shares shared.selfhosted.example.
  assert.equal(
    (
      (await controller.handleMessage(
        { type: "kyverify:ui:remove-origin", origin: portA },
        uiSender,
      )) as { readonly ok: boolean }
    ).ok,
    true,
  );
  assert.equal(fake.grantedPatterns.has("https://shared.selfhosted.example/*"), true);

  // Removing portB revokes host permission since no enrolled origin remains on that host.
  assert.equal(
    (
      (await controller.handleMessage(
        { type: "kyverify:ui:remove-origin", origin: portB },
        uiSender,
      )) as { readonly ok: boolean }
    ).ok,
    true,
  );
  assert.equal(fake.grantedPatterns.has("https://shared.selfhosted.example/*"), false);
});

test("Chrome commit preserves same-document mismatch recorded while awaiting final host permission check", async () => {
  const fx = await makeTestTrustFixture();
  const manifest = await makeTestManifest({ sequence: 42, min_sequence: 39 });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const origin = "https://drive.krotri.app";
  const tabId = 51;
  const docId = "doc-chrome-perm-mismatch-race";
  const fake = createFakeExtensionApi({
    firefox: false,
    grantedOrigins: [origin],
    activeTab: { id: tabId, url: `${origin}/` },
  });

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  assert.ok(fake.api.permissions);
  const origContains = fake.api.permissions.contains.bind(fake.api.permissions);
  let commitContainsCount = 0;
  let markFinalCheckStarted!: () => void;
  const finalCheckStarted = new Promise<void>((resolve) => {
    markFinalCheckStarted = resolve;
  });
  let resolveFinalCheck!: (granted: boolean) => void;
  const finalCheckGate = new Promise<boolean>((resolve) => {
    resolveFinalCheck = resolve;
  });
  let interceptCommit = false;

  fake.api.permissions.contains = async (perms) => {
    if (interceptCommit && perms.origins?.includes(`${origin}/*`) === true) {
      commitContainsCount += 1;
      if (commitContainsCount === 2) {
        markFinalCheckStarted();
        return finalCheckGate;
      }
    }
    return origContains(perms);
  };

  interceptCommit = true;
  const navPromise = navigateChrome(fake, controller, {
    tabId,
    frameId: 0,
    url: `${origin}/`,
    documentId: docId,
  });
  await finalCheckStarted;

  // Same-document mismatch arrives while the final permissions.contains is in flight.
  await controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/evil.js" },
    {
      id: "ext-test-id",
      origin,
      url: `${origin}/`,
      frameId: 0,
      documentId: docId,
      tab: { id: tabId, url: `${origin}/` },
    },
  );
  assert.equal(fake.badgeByTab.get(tabId), "!");

  // Permission check resolves as granted -> MUST NOT overwrite mismatch with verified.
  interceptCommit = false;
  resolveFinalCheck(true);
  await navPromise;

  assert.equal(fake.badgeByTab.get(tabId), "!");
  const popup = (await controller.handleMessage(
    { type: "kyverify:ui:get-popup-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/popup.html" },
  )) as { readonly verdict: { readonly kind: string } | null };
  assert.equal(popup.verdict?.kind, "mismatch");

  const hello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin,
      url: `${origin}/`,
      frameId: 0,
      documentId: docId,
      tab: { id: tabId, url: `${origin}/` },
    },
  )) as { readonly ok: boolean; readonly verified?: boolean };
  assert.equal(hello.ok, false);
  assert.notEqual(hello.verified, true);
});

test("Firefox publishFirefoxVerified preserves same-document mismatch recorded while awaiting host permission check", async () => {
  const fx = await makeTestTrustFixture();
  const indexHtml = "<!doctype html><title>KyDrive</title>";
  const manifest = await makeTestManifest({
    sequence: 42,
    min_sequence: 39,
    htmlBytes: utf8ToBytes(indexHtml),
  });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const origin = "https://drive.krotri.app";
  const tabId = 52;
  const fake = createFakeExtensionApi({
    firefox: true,
    grantedOrigins: [origin],
    activeTab: { id: tabId, url: `${origin}/` },
  });

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "136" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  await fake.triggerBeforeRequest({
    requestId: "ff-perm-mismatch-race",
    url: `${origin}/`,
    tabId,
    frameId: 0,
    type: "main_frame",
  });
  const rec = fake.getFilterRecord("ff-perm-mismatch-race");
  assert.ok(rec);
  const bytes = utf8ToBytes(indexHtml);
  rec.filter.ondata?.({ data: bytes.buffer as ArrayBuffer });
  rec.filter.onstop?.();
  await waitForFilterDone(rec);

  assert.ok(fake.api.permissions);
  const origContains = fake.api.permissions.contains.bind(fake.api.permissions);
  let commitContainsCount = 0;
  let markPublishCheckStarted!: () => void;
  const publishCheckStarted = new Promise<void>((resolve) => {
    markPublishCheckStarted = resolve;
  });
  let resolvePublishCheck!: (granted: boolean) => void;
  const publishCheckGate = new Promise<boolean>((resolve) => {
    resolvePublishCheck = resolve;
  });
  let interceptCommit = false;

  fake.api.permissions.contains = async (perms) => {
    if (interceptCommit && perms.origins?.includes(`${origin}/*`) === true) {
      commitContainsCount += 1;
      if (commitContainsCount === 2) {
        markPublishCheckStarted();
        return publishCheckGate;
      }
    }
    return origContains(perms);
  };

  interceptCommit = true;
  const commitPromise = controller.handleMainFrameCommit({
    tabId,
    frameId: 0,
    url: `${origin}/`,
  });
  await publishCheckStarted;

  // Same-document mismatch arrives while publishFirefoxVerified awaits host permission.
  await controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "/evil-ff.js" },
    {
      id: "ext-test-id",
      origin,
      url: `${origin}/`,
      frameId: 0,
      tab: { id: tabId, url: `${origin}/` },
    },
  );
  assert.equal(fake.badgeByTab.get(tabId), "!");

  interceptCommit = false;
  resolvePublishCheck(true);
  await commitPromise;

  assert.equal(fake.badgeByTab.get(tabId), "!");
  const popup = (await controller.handleMessage(
    { type: "kyverify:ui:get-popup-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/popup.html" },
  )) as { readonly verdict: { readonly kind: string } | null };
  assert.equal(popup.verdict?.kind, "mismatch");

  const hello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin,
      url: `${origin}/`,
      frameId: 0,
      tab: { id: tabId, url: `${origin}/` },
    },
  )) as { readonly ok: boolean; readonly verified?: boolean };
  assert.equal(hello.ok, false);
  assert.notEqual(hello.verified, true);
});

test("remove-origin does not revoke host permission if another origin on the same host enrolls concurrently", async () => {
  const fx = await makeTestTrustFixture();
  const originA = "https://race.selfhosted.example:8443";
  const originB = "https://race.selfhosted.example:9443";
  const hostPattern = "https://race.selfhosted.example/*";

  const fake = createFakeExtensionApi({
    firefox: false,
    grantedOrigins: [originA],
  });
  assert.ok(fake.api.permissions);
  const origRemove = fake.api.permissions.remove.bind(fake.api.permissions);
  fake.api.permissions.remove = async (perms) => {
    const res = await origRemove(perms);
    for (const pattern of perms.origins ?? []) {
      fake.revokeOriginPermission(pattern, true);
    }
    return res;
  };

  let holdScriptSyncOnce = false;
  let markScriptSyncPaused!: () => void;
  const scriptSyncPaused = new Promise<void>((resolve) => {
    markScriptSyncPaused = resolve;
  });
  let releaseScriptSync!: () => void;
  const scriptSyncGate = new Promise<void>((resolve) => {
    releaseScriptSync = resolve;
  });

  assert.ok(fake.api.scripting);
  const origRegister = fake.api.scripting.registerContentScripts.bind(fake.api.scripting);
  fake.api.scripting.registerContentScripts = async (scripts) => {
    if (holdScriptSyncOnce) {
      holdScriptSyncOnce = false;
      markScriptSyncPaused();
      await scriptSyncGate;
    }
    return origRegister(scripts);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async () => new Response("", { status: 404 }),
  });
  controller.registerListeners();
  await controller.init();

  const uiSender = { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" };
  assert.equal(
    (
      (await controller.handleMessage(
        { type: "kyverify:ui:enrol-origin", origin: originA, app: "kydrive-web", channel: "stable" },
        uiSender,
      )) as { readonly ok: boolean }
    ).ok,
    true,
  );

  let markOriginBSaved!: () => void;
  const originBSaved = new Promise<void>((resolve) => {
    markOriginBSaved = resolve;
  });
  const origLocalSet = fake.api.storage.local.set.bind(fake.api.storage.local);
  fake.api.storage.local.set = async (items) => {
    await origLocalSet(items);
    const saved = items["kyverify.userOrigins"] as
      | ReadonlyArray<{ readonly origin: string }>
      | undefined;
    if (saved?.some((o) => o.origin === originB) === true) {
      markOriginBSaved();
    }
  };

  // Start removing originA and pause while it awaits syncContentScripts after releasing the lock.
  holdScriptSyncOnce = true;
  const removePromise = controller.handleMessage(
    { type: "kyverify:ui:remove-origin", origin: originA },
    uiSender,
  );
  await scriptSyncPaused;

  // Concurrently enroll originB sharing the same host pattern while remove-origin is mid-sync.
  // Do not await enrolBPromise before releasing scriptSyncGate because syncContentScripts
  // serializes concurrent calls on the shared promise.
  const enrolBPromise = controller.handleMessage(
    { type: "kyverify:ui:enrol-origin", origin: originB, app: "kypost-web", channel: "stable" },
    uiSender,
  );
  await originBSaved;

  // Release remove-origin to finish; it MUST revalidate under the lock and skip permissions.remove.
  releaseScriptSync();
  const [removeRes, enrolB] = (await Promise.all([removePromise, enrolBPromise])) as [
    { readonly ok: boolean },
    { readonly ok: boolean },
  ];
  assert.equal(removeRes.ok, true);
  assert.equal(enrolB.ok, true);

  // Allow any asynchronous permissions.onRemoved listener triggered by a bad revoke to settle.
  for (let i = 0; i < 6; i += 1) {
    await new Promise<void>((resolve) => setImmediate(resolve));
  }

  assert.equal(fake.grantedPatterns.has(hostPattern), true);
  const stored = fake.localData["kyverify.userOrigins"] as ReadonlyArray<{
    readonly origin: string;
  }>;
  assert.deepEqual(
    stored.map((o) => o.origin),
    [originB],
  );
  const settings = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    uiSender,
  )) as {
    readonly enrolledOrigins: ReadonlyArray<{
      readonly origin: string;
      readonly hostPermissionGranted: boolean;
    }>;
  };
  const entryB = settings.enrolledOrigins.find((o) => o.origin === originB);
  assert.equal(entryB?.hostPermissionGranted, true);
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${originB}/`),
    true,
  );
});

test("transient permissions.contains failure during startup disables verification without deleting saved user enrollment", async () => {
  const fx = await makeTestTrustFixture();
  const manifest = await makeTestManifest({ sequence: 42, min_sequence: 39 });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const savedOrigin = "https://transient-error.selfhosted.example";
  const tabId = 53;
  const fake = createFakeExtensionApi({
    firefox: false,
    initialLocalData: {
      "kyverify.userOrigins": [
        { origin: savedOrigin, app: "kydrive-web", channel: "stable", source: "user" },
      ],
    },
    grantedOrigins: [savedOrigin],
    activeTab: { id: tabId, url: `${savedOrigin}/` },
  });

  assert.ok(fake.api.permissions);
  const origContains = fake.api.permissions.contains.bind(fake.api.permissions);
  let throwForSavedOrigin = true;
  fake.api.permissions.contains = async (perms) => {
    if (throwForSavedOrigin && perms.origins?.includes(`${savedOrigin}/*`) === true) {
      throw new Error("transient permissions API error");
    }
    return origContains(perms);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // Saved enrollment MUST remain intact in storage.local (not pruned on API error).
  const storedAfterInit = fake.localData["kyverify.userOrigins"] as ReadonlyArray<{
    readonly origin: string;
  }>;
  assert.deepEqual(
    storedAfterInit.map((o) => o.origin),
    [savedOrigin],
  );

  // Verification MUST stay disabled (fail-closed) while the check fails.
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${savedOrigin}/`),
    false,
  );
  assert.equal(
    fake.getRegisteredScripts().some((s) => s.matches.includes(`${savedOrigin}/*`)),
    false,
  );

  await navigateChrome(fake, controller, {
    tabId,
    frameId: 0,
    url: `${savedOrigin}/`,
    documentId: "doc-transient-err",
  });
  assert.equal(fake.badgeByTab.get(tabId), "PERM");

  // Even after navigating and opening popup during the transient error, enrollment stays preserved.
  const popupDuringError = (await controller.handleMessage(
    { type: "kyverify:ui:get-popup-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/popup.html" },
  )) as {
    readonly enrolled: { readonly origin: string } | null;
    readonly hostPermissionGranted: boolean;
    readonly verdict: { readonly kind: string } | null;
  };
  assert.equal(popupDuringError.enrolled?.origin, savedOrigin);
  assert.equal(popupDuringError.hostPermissionGranted, false);
  assert.equal(popupDuringError.verdict?.kind, "permission-missing");
  assert.deepEqual(
    (fake.localData["kyverify.userOrigins"] as ReadonlyArray<{ readonly origin: string }>).map(
      (o) => o.origin,
    ),
    [savedOrigin],
  );

  // Once the transient API failure resolves, recheck restores active verification cleanly.
  throwForSavedOrigin = false;
  const recheck = (await controller.handleMessage(
    { type: "kyverify:ui:recheck-origin-permission", origin: savedOrigin },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly ok: boolean; readonly hostPermissionGranted: boolean };
  assert.equal(recheck.ok, true);
  assert.equal(recheck.hostPermissionGranted, true);
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${savedOrigin}/`),
    true,
  );

  await navigateChrome(fake, controller, {
    tabId,
    frameId: 0,
    url: `${savedOrigin}/`,
    documentId: "doc-transient-recovered",
  });
  assert.equal(fake.badgeByTab.get(tabId), "OK");
});

test("enrol-origin waits for in-flight remove-origin permissions.remove and fails closed once revoked", async () => {
  const fx = await makeTestTrustFixture();
  const originA = "https://serialize-remove.selfhosted.example:8443";
  const originB = "https://serialize-remove.selfhosted.example:9443";
  const hostPattern = "https://serialize-remove.selfhosted.example/*";

  const fake = createFakeExtensionApi({
    firefox: false,
    grantedOrigins: [originA],
  });
  assert.ok(fake.api.permissions);
  const origRemove = fake.api.permissions.remove.bind(fake.api.permissions);

  let holdRemoveOnce = false;
  let markRemovePaused!: () => void;
  const removePaused = new Promise<void>((resolve) => {
    markRemovePaused = resolve;
  });
  let releaseRemove!: () => void;
  const removeGate = new Promise<void>((resolve) => {
    releaseRemove = resolve;
  });

  fake.api.permissions.remove = async (perms) => {
    if (holdRemoveOnce) {
      holdRemoveOnce = false;
      markRemovePaused();
      await removeGate;
    }
    const res = await origRemove(perms);
    for (const pattern of perms.origins ?? []) {
      fake.revokeOriginPermission(pattern, true);
    }
    return res;
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async () => new Response("", { status: 404 }),
  });
  controller.registerListeners();
  await controller.init();

  const uiSender = { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" };
  assert.equal(
    (
      (await controller.handleMessage(
        { type: "kyverify:ui:enrol-origin", origin: originA, app: "kydrive-web", channel: "stable" },
        uiSender,
      )) as { readonly ok: boolean }
    ).ok,
    true,
  );

  // Pause remove-origin inside permissions.remove (holding withUserOriginsLock).
  holdRemoveOnce = true;
  const removePromise = controller.handleMessage(
    { type: "kyverify:ui:remove-origin", origin: originA },
    uiSender,
  );
  await removePaused;

  // Start concurrent enrol-origin for originB while permission is still momentarily granted.
  const enrolBPromise = controller.handleMessage(
    { type: "kyverify:ui:enrol-origin", origin: originB, app: "kypost-web", channel: "stable" },
    uiSender,
  );

  // Release permissions.remove; enrol-origin MUST wait for it and then reject.
  releaseRemove();
  const [removeRes, enrolB] = (await Promise.all([removePromise, enrolBPromise])) as [
    { readonly ok: boolean },
    { readonly ok: boolean; readonly error?: string },
  ];
  assert.equal(removeRes.ok, true);
  assert.equal(enrolB.ok, false);
  assert.equal(enrolB.error, "host-permission-not-granted");
  assert.equal(fake.grantedPatterns.has(hostPattern), false);
  const stored = fake.localData["kyverify.userOrigins"] as ReadonlyArray<{
    readonly origin: string;
  }>;
  assert.deepEqual(stored, []);
});

test("handlePermissionsRemoved disables enforcement on API error without deleting saved enrollment while pruning confirmed revocations", async () => {
  const fx = await makeTestTrustFixture();
  const revokedOrigin = "https://revoked-confirmed.selfhosted.example";
  const erroredOrigin = "https://error-preserved.selfhosted.example";

  const fake = createFakeExtensionApi({
    firefox: false,
    initialLocalData: {
      "kyverify.userOrigins": [
        { origin: revokedOrigin, app: "kydrive-web", channel: "stable", source: "user" },
        { origin: erroredOrigin, app: "kypost-web", channel: "stable", source: "user" },
      ],
    },
    grantedOrigins: [revokedOrigin, erroredOrigin],
  });

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async () => new Response("", { status: 404 }),
  });
  controller.registerListeners();
  await controller.init();

  assert.ok(fake.api.permissions);
  const origContains = fake.api.permissions.contains.bind(fake.api.permissions);
  let throwForErrored = true;
  fake.api.permissions.contains = async (perms) => {
    if (throwForErrored && perms.origins?.includes(`${erroredOrigin}/*`) === true) {
      throw new Error("transient permissions check error");
    }
    return origContains(perms);
  };

  fake.revokeOriginPermission(`${revokedOrigin}/*`, false);
  await controller.handlePermissionsRemoved();

  // Confirmed revoked origin is pruned; transiently errored origin stays saved in storage.local.
  const stored = fake.localData["kyverify.userOrigins"] as ReadonlyArray<{
    readonly origin: string;
  }>;
  assert.deepEqual(
    stored.map((o) => o.origin),
    [erroredOrigin],
  );
  // Both origins must have DNR rules and content scripts removed (fail-closed).
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${revokedOrigin}/`),
    false,
  );
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${erroredOrigin}/`),
    false,
  );
  assert.equal(
    fake.getRegisteredScripts().some((s) => s.matches.includes(`${erroredOrigin}/*`)),
    false,
  );

  // Recovery after transient error clears restores enforcement for erroredOrigin.
  throwForErrored = false;
  await controller.handlePermissionsAdded();
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${erroredOrigin}/`),
    true,
  );
});

test("transient permissions.contains error fails closed and recovers automatically on Chrome navigation without reload or explicit recheck", async () => {
  const fx = await makeTestTrustFixture();
  const manifest = await makeTestManifest({ sequence: 42, min_sequence: 39 });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const savedOrigin = "https://nav-recover.selfhosted.example";
  const tabId = 60;
  const fake = createFakeExtensionApi({
    firefox: false,
    initialLocalData: {
      "kyverify.userOrigins": [
        { origin: savedOrigin, app: "kydrive-web", channel: "stable", source: "user" },
      ],
    },
    grantedOrigins: [savedOrigin],
    activeTab: { id: tabId, url: `${savedOrigin}/` },
  });

  assert.ok(fake.api.permissions);
  const origContains = fake.api.permissions.contains.bind(fake.api.permissions);
  let throwForSaved = true;
  fake.api.permissions.contains = async (perms) => {
    if (throwForSaved && perms.origins?.includes(`${savedOrigin}/*`) === true) {
      throw new Error("transient permissions API failure");
    }
    return origContains(perms);
  };

  let originManifestFetches = 0;
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (url.startsWith(`${savedOrigin}/`)) {
        originManifestFetches += 1;
        return new Response(JSON.stringify(env), { status: 200 });
      }
      if (url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // Fail closed while permissions.contains throws: no DNR, no content script, no manifest fetch, enrollment kept.
  assert.equal(originManifestFetches, 0);
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${savedOrigin}/`),
    false,
  );
  assert.equal(
    fake.getRegisteredScripts().some((s) => s.matches.includes(`${savedOrigin}/*`)),
    false,
  );

  await navigateChrome(fake, controller, {
    tabId,
    frameId: 0,
    url: `${savedOrigin}/`,
    documentId: "doc-while-throwing",
  });
  assert.equal(fake.badgeByTab.get(tabId), "PERM");

  const refreshDuringError = (await controller.handleMessage(
    { type: "kyverify:ui:refresh-manifests" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as { readonly ok: boolean; readonly changed: boolean };
  assert.equal(refreshDuringError.ok, true);
  assert.equal(originManifestFetches, 0);
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${savedOrigin}/`),
    false,
  );

  // Transient error clears. Do NOT call handlePermissionsAdded or recheck-origin-permission.
  throwForSaved = false;

  // Navigation 1 detects the recovered permission, runs full activation, and leaves this
  // pre-DNR document unverified (not stuck on PERM and never falsely verified).
  await navigateChrome(fake, controller, {
    tabId,
    frameId: 0,
    url: `${savedOrigin}/`,
    documentId: "doc-first-after-recovery",
  });
  assert.ok(originManifestFetches > 0);
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${savedOrigin}/`),
    true,
  );
  assert.equal(
    fake.getRegisteredScripts().some((s) => s.matches.includes(`${savedOrigin}/*`)),
    true,
  );
  assert.equal(fake.badgeByTab.get(tabId), "");

  // Navigation 2 loads under the newly installed DNR policy and verifies automatically.
  await navigateChrome(fake, controller, {
    tabId,
    frameId: 0,
    url: `${savedOrigin}/`,
    documentId: "doc-second-after-recovery",
  });
  assert.equal(fake.badgeByTab.get(tabId), "OK");

  const hello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: savedOrigin,
      url: `${savedOrigin}/`,
      frameId: 0,
      documentId: "doc-second-after-recovery",
      tab: { id: tabId, url: `${savedOrigin}/` },
    },
  )) as { readonly ok: boolean; readonly verified?: boolean };
  assert.equal(hello.ok, true);
  assert.equal(hello.verified, true);
});

test("transient permissions.contains error recovers automatically via popup, settings, and manifest refresh, and stays fail-closed if activation fails", async () => {
  const fx = await makeTestTrustFixture();
  const manifest = await makeTestManifest({ sequence: 42, min_sequence: 39 });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const uiPaths: ReadonlyArray<"popup" | "settings" | "refresh"> = [
    "popup",
    "settings",
    "refresh",
  ];

  for (const trigger of uiPaths) {
    const savedOrigin = `https://${trigger}-recover.selfhosted.example`;
    const tabId = 61;
    const fake = createFakeExtensionApi({
      firefox: false,
      initialLocalData: {
        "kyverify.userOrigins": [
          { origin: savedOrigin, app: "kydrive-web", channel: "stable", source: "user" },
        ],
      },
      grantedOrigins: [savedOrigin],
      activeTab: { id: tabId, url: `${savedOrigin}/` },
    });

    assert.ok(fake.api.permissions);
    const origContains = fake.api.permissions.contains.bind(fake.api.permissions);
    let throwForSaved = true;
    fake.api.permissions.contains = async (perms) => {
      if (throwForSaved && perms.origins?.includes(`${savedOrigin}/*`) === true) {
        throw new Error("transient permissions error");
      }
      return origContains(perms);
    };

    const controller = new KyVerifyController(fake.api, {
      trustAnchors: fx.trustAnchors1of1,
      browserInfo: { name: "chrome", majorVersion: "141" },
      fetchFn: async (url) => {
        if (url.startsWith(`${savedOrigin}/`) || url.includes("kydrive-web")) {
          return new Response(JSON.stringify(env), { status: 200 });
        }
        return new Response("", { status: 404 });
      },
    });
    controller.registerListeners();
    await controller.init();

    await navigateChrome(fake, controller, {
      tabId,
      frameId: 0,
      url: `${savedOrigin}/`,
      documentId: `doc-err-${trigger}`,
    });
    assert.equal(fake.badgeByTab.get(tabId), "PERM");

    // Transient permission error clears.
    throwForSaved = false;

    if (trigger === "popup") {
      const popup = (await controller.handleMessage(
        { type: "kyverify:ui:get-popup-state" },
        { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/popup.html" },
      )) as {
        readonly ok: boolean;
        readonly hostPermissionGranted: boolean;
        readonly verdict: { readonly kind: string } | null;
      };
      assert.equal(popup.ok, true);
      assert.equal(popup.hostPermissionGranted, true);
      assert.equal(popup.verdict?.kind, "unknown");
      assert.equal(fake.badgeByTab.get(tabId), "");
    } else if (trigger === "settings") {
      // Simulate a transient DNR update error first: settings MUST NOT claim Granted while unactivated.
      assert.ok(fake.api.declarativeNetRequest);
      const origUpdate = fake.api.declarativeNetRequest.updateDynamicRules.bind(
        fake.api.declarativeNetRequest,
      );
      let failDnrOnce = true;
      fake.api.declarativeNetRequest.updateDynamicRules = async (opts) => {
        if (failDnrOnce) {
          failDnrOnce = false;
          throw new Error("transient DNR failure during recovery");
        }
        return origUpdate(opts);
      };
      const failedSettings = (await controller.handleMessage(
        { type: "kyverify:ui:get-settings-state" },
        { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
      )) as {
        readonly enrolledOrigins: ReadonlyArray<{
          readonly origin: string;
          readonly hostPermissionGranted: boolean;
        }>;
      };
      const failedEntry = failedSettings.enrolledOrigins.find((o) => o.origin === savedOrigin);
      assert.equal(failedEntry?.hostPermissionGranted, false);
      assert.equal(fake.badgeByTab.get(tabId), "PERM");

      // Next settings load succeeds and restores enforcement cleanly.
      const settings = (await controller.handleMessage(
        { type: "kyverify:ui:get-settings-state" },
        { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
      )) as {
        readonly enrolledOrigins: ReadonlyArray<{
          readonly origin: string;
          readonly hostPermissionGranted: boolean;
        }>;
      };
      const entry = settings.enrolledOrigins.find((o) => o.origin === savedOrigin);
      assert.equal(entry?.hostPermissionGranted, true);
      assert.equal(fake.badgeByTab.get(tabId), "");
    } else {
      const refreshed = (await controller.handleMessage(
        { type: "kyverify:ui:refresh-manifests" },
        { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
      )) as { readonly ok: boolean; readonly changed: boolean };
      assert.equal(refreshed.ok, true);
      assert.equal(refreshed.changed, true);
      assert.equal(fake.badgeByTab.get(tabId), "");
    }

    assert.equal(
      fake.dnrRules.some((r) => r.condition.urlFilter === `|${savedOrigin}/`),
      true,
      `expected DNR rule restored via ${trigger}`,
    );
    assert.equal(
      fake.getRegisteredScripts().some((s) => s.matches.includes(`${savedOrigin}/*`)),
      true,
      `expected content script restored via ${trigger}`,
    );

    // Next page load verifies immediately to OK.
    await navigateChrome(fake, controller, {
      tabId,
      frameId: 0,
      url: `${savedOrigin}/`,
      documentId: `doc-ok-${trigger}`,
    });
    assert.equal(fake.badgeByTab.get(tabId), "OK");
  }
});

test("transient permissions.contains error recovers automatically on Firefox navigation without reload or explicit recheck", async () => {
  const fx = await makeTestTrustFixture();
  const indexHtml = "<!doctype html><title>KyDrive Firefox Recovery</title>";
  const manifest = await makeTestManifest({
    sequence: 42,
    min_sequence: 39,
    htmlBytes: utf8ToBytes(indexHtml),
  });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const savedOrigin = "https://ff-recover.selfhosted.example";
  const tabId = 62;
  const fake = createFakeExtensionApi({
    firefox: true,
    initialLocalData: {
      "kyverify.userOrigins": [
        { origin: savedOrigin, app: "kydrive-web", channel: "stable", source: "user" },
      ],
    },
    grantedOrigins: [savedOrigin],
    activeTab: { id: tabId, url: `${savedOrigin}/` },
  });

  assert.ok(fake.api.permissions);
  const origContains = fake.api.permissions.contains.bind(fake.api.permissions);
  let throwForSaved = true;
  fake.api.permissions.contains = async (perms) => {
    if (throwForSaved && perms.origins?.includes(`${savedOrigin}/*`) === true) {
      throw new Error("transient Firefox permissions error");
    }
    return origContains(perms);
  };

  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "136" },
    fetchFn: async (url) => {
      if (url.startsWith(`${savedOrigin}/`) || url.includes("kydrive-web")) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  // While throwing: no StreamFilter, no content script, commit marks PERM, saved enrollment kept.
  await fake.triggerBeforeRequest({
    requestId: "ff-err-1",
    url: `${savedOrigin}/`,
    tabId,
    frameId: 0,
    type: "main_frame",
  });
  assert.equal(fake.getFilterRecord("ff-err-1"), undefined);
  await controller.handleMainFrameCommit({ tabId, frameId: 0, url: `${savedOrigin}/` });
  assert.equal(fake.badgeByTab.get(tabId), "PERM");
  assert.equal(
    fake.getRegisteredScripts().some((s) => s.matches.includes(`${savedOrigin}/*`)),
    false,
  );

  // Transient error clears; next commit activates enforcement automatically without explicit recheck.
  throwForSaved = false;
  await fake.triggerBeforeRequest({
    requestId: "ff-recover-1",
    url: `${savedOrigin}/`,
    tabId,
    frameId: 0,
    type: "main_frame",
  });
  assert.equal(fake.getFilterRecord("ff-recover-1"), undefined);
  await controller.handleMainFrameCommit({ tabId, frameId: 0, url: `${savedOrigin}/` });
  assert.equal(fake.badgeByTab.get(tabId), "");
  assert.equal(
    fake.getRegisteredScripts().some((s) => s.matches.includes(`${savedOrigin}/*`)),
    true,
  );

  // Following navigation attaches StreamFilter and verifies cleanly to OK.
  await fake.triggerBeforeRequest({
    requestId: "ff-recover-2",
    url: `${savedOrigin}/`,
    tabId,
    frameId: 0,
    type: "main_frame",
  });
  const rec = fake.getFilterRecord("ff-recover-2");
  assert.ok(rec);
  const bytes = utf8ToBytes(indexHtml);
  rec.filter.ondata?.({ data: bytes.buffer as ArrayBuffer });
  rec.filter.onstop?.();
  await waitForFilterDone(rec);
  await controller.handleMainFrameCommit({ tabId, frameId: 0, url: `${savedOrigin}/` });
  assert.equal(fake.badgeByTab.get(tabId), "OK");
});

test("real host permission revocation stays disabled across navigation, popup, settings, and refresh until granted again", async () => {
  const fx = await makeTestTrustFixture();
  const manifest = await makeTestManifest({ sequence: 42, min_sequence: 39 });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const managedOrigin = "https://managed-revoke.corp.example";
  const userOrigin = "https://user-revoke.selfhosted.example";
  const managedTabId = 63;
  const userTabId = 64;
  const fake = createFakeExtensionApi({
    firefox: false,
    managedData: {
      origins: [{ origin: managedOrigin, app: "kydrive-web", channel: "stable" }],
    },
    initialLocalData: {
      "kyverify.userOrigins": [
        { origin: userOrigin, app: "kydrive-web", channel: "stable", source: "user" },
      ],
    },
    grantedOrigins: [managedOrigin, userOrigin],
    activeTab: { id: managedTabId, url: `${managedOrigin}/` },
  });

  let managedFetchesAfterRevoke = 0;
  let userFetchesAfterRevoke = 0;
  let countingRevokedFetches = false;
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) => {
      if (countingRevokedFetches && url.startsWith(`${managedOrigin}/`)) {
        managedFetchesAfterRevoke += 1;
      }
      if (countingRevokedFetches && url.startsWith(`${userOrigin}/`)) {
        userFetchesAfterRevoke += 1;
      }
      if (
        url.startsWith(`${managedOrigin}/`) ||
        url.startsWith(`${userOrigin}/`) ||
        url.includes("kydrive-web") ||
        url.includes("kypost-web")
      ) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });
  controller.registerListeners();
  await controller.init();

  await navigateChrome(fake, controller, {
    tabId: managedTabId,
    frameId: 0,
    url: `${managedOrigin}/`,
    documentId: "doc-managed-ok",
  });
  await navigateChrome(fake, controller, {
    tabId: userTabId,
    frameId: 0,
    url: `${userOrigin}/`,
    documentId: "doc-user-ok",
  });
  assert.equal(fake.badgeByTab.get(managedTabId), "OK");
  assert.equal(fake.badgeByTab.get(userTabId), "OK");

  // Confirmed revocation of both origins.
  fake.revokeOriginPermission(managedOrigin);
  fake.revokeOriginPermission(userOrigin);
  await controller.handlePermissionsRemoved();
  countingRevokedFetches = true;

  assert.equal(fake.badgeByTab.get(managedTabId), "PERM");
  assert.equal(fake.badgeByTab.get(userTabId), "PERM");
  assert.equal(
    fake.dnrRules.some(
      (r) =>
        r.condition.urlFilter === `|${managedOrigin}/` ||
        r.condition.urlFilter === `|${userOrigin}/`,
    ),
    false,
  );
  assert.deepEqual(fake.localData["kyverify.userOrigins"], []);

  // Subsequent navigation, popup, settings, manifest refresh, and handlePermissionsAdded MUST keep both disabled.
  await navigateChrome(fake, controller, {
    tabId: managedTabId,
    frameId: 0,
    url: `${managedOrigin}/`,
    documentId: "doc-managed-revoked",
  });
  await navigateChrome(fake, controller, {
    tabId: userTabId,
    frameId: 0,
    url: `${userOrigin}/`,
    documentId: "doc-user-revoked",
  });
  assert.equal(fake.badgeByTab.get(managedTabId), "PERM");
  assert.equal(fake.badgeByTab.get(userTabId), "");

  const popup = (await controller.handleMessage(
    { type: "kyverify:ui:get-popup-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/popup.html" },
  )) as {
    readonly hostPermissionGranted: boolean;
    readonly verdict: { readonly kind: string } | null;
  };
  assert.equal(popup.hostPermissionGranted, false);
  assert.equal(popup.verdict?.kind, "permission-missing");

  const settings = (await controller.handleMessage(
    { type: "kyverify:ui:get-settings-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  )) as {
    readonly enrolledOrigins: ReadonlyArray<{
      readonly origin: string;
      readonly hostPermissionGranted: boolean;
    }>;
  };
  assert.equal(
    settings.enrolledOrigins.find((o) => o.origin === managedOrigin)?.hostPermissionGranted,
    false,
  );
  assert.equal(
    settings.enrolledOrigins.find((o) => o.origin === userOrigin),
    undefined,
  );

  await controller.handleMessage(
    { type: "kyverify:ui:refresh-manifests" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/settings.html" },
  );
  await controller.handlePermissionsAdded();

  assert.equal(managedFetchesAfterRevoke, 0);
  assert.equal(userFetchesAfterRevoke, 0);
  assert.equal(
    fake.dnrRules.some(
      (r) =>
        r.condition.urlFilter === `|${managedOrigin}/` ||
        r.condition.urlFilter === `|${userOrigin}/`,
    ),
    false,
  );
  assert.equal(
    fake.getRegisteredScripts().some(
      (s) => s.matches.includes(`${managedOrigin}/*`) || s.matches.includes(`${userOrigin}/*`),
    ),
    false,
  );

  // Granting host permission again for managedOrigin allows automatic recovery on the next check,
  // while pruned userOrigin stays unenrolled even if host permission is re-granted.
  fake.grantOriginPermission(managedOrigin);
  fake.grantOriginPermission(userOrigin);
  const popupAfterRegrant = (await controller.handleMessage(
    { type: "kyverify:ui:get-popup-state" },
    { id: "ext-test-id", url: "chrome-extension://ext-test-id/ui/popup.html" },
  )) as {
    readonly hostPermissionGranted: boolean;
    readonly verdict: { readonly kind: string } | null;
  };
  assert.equal(popupAfterRegrant.hostPermissionGranted, true);
  assert.equal(popupAfterRegrant.verdict?.kind, "unknown");
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${managedOrigin}/`),
    true,
  );
  assert.equal(
    fake.dnrRules.some((r) => r.condition.urlFilter === `|${userOrigin}/`),
    false,
  );

  await navigateChrome(fake, controller, {
    tabId: managedTabId,
    frameId: 0,
    url: `${managedOrigin}/`,
    documentId: "doc-managed-regranted",
  });
  assert.equal(fake.badgeByTab.get(managedTabId), "OK");
});

// §11 "Substituted page" (second realm) and "Changed files" on Chrome: a subframe of an
// enrolled document may report a violation, charged to the top document, but may never
// handshake; a listed script the browser refused is a hash mismatch.
test("subframe violation reports turn the top document red; subframes never handshake; refused scripts are hash mismatches", async () => {
  const fx = await makeTestTrustFixture();
  const manifest = await makeTestManifest({ sequence: 42, min_sequence: 39 });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const fake = createFakeExtensionApi({ firefox: false });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "chrome", majorVersion: "141" },
    fetchFn: async (url) =>
      url.includes("kydrive-web")
        ? new Response(JSON.stringify(env), { status: 200 })
        : new Response("", { status: 404 }),
  });
  controller.registerListeners();
  await controller.init();

  const sender = (tabId: number, frameId: number, documentId: string) => ({
    id: "ext-test-id",
    origin: "https://drive.krotri.app",
    url: frameId === 0 ? "https://drive.krotri.app/" : "about:blank",
    frameId,
    documentId,
    tab: { id: tabId, url: "https://drive.krotri.app/" },
  });
  const hello = async (s: ReturnType<typeof sender>) =>
    (await controller.handleMessage({ type: "kyverify:cs:hello" }, s)) as {
      readonly ok: boolean;
      readonly verified: boolean;
    };

  // Second realm: tab 5's top document verifies, then an about:blank subframe reports.
  await navigateChrome(fake, controller, { tabId: 5, frameId: 0, url: "https://drive.krotri.app/", documentId: "top-5" });
  assert.equal((await hello(sender(5, 0, "top-5"))).verified, true);
  assert.equal((await hello(sender(5, 3, "sub-5"))).ok, false, "a subframe must never handshake");
  await controller.handleMessage(
    { type: "kyverify:cs:csp-violation", directive: "script-src", blockedUri: "eval" },
    sender(5, 3, "sub-5"),
  );
  assert.equal((await hello(sender(5, 0, "top-5"))).verified, false);
  assert.equal(fake.badgeByTab.get(5), "!");

  // Changed file: the browser refused the listed script's bytes.
  await navigateChrome(fake, controller, { tabId: 6, frameId: 0, url: "https://drive.krotri.app/", documentId: "top-6" });
  assert.equal((await hello(sender(6, 0, "top-6"))).verified, true);
  await controller.handleMessage(
    { type: "kyverify:cs:script-blocked", path: "/assets/index-3f9a.js?v=2" },
    sender(6, 0, "top-6"),
  );
  assert.equal((await hello(sender(6, 0, "top-6"))).verified, false);
  assert.equal(fake.badgeByTab.get(6), "!");
  const records = fake.localData["kyverify.mismatchRecords"] as readonly {
    readonly kind: string;
    readonly resources: readonly { readonly path: string; readonly expected?: string }[];
  }[];
  const blocked = records.find((r) => r.resources[0]?.path === "/assets/index-3f9a.js");
  assert.equal(blocked?.kind, "hash-mismatch");
  assert.equal(blocked?.resources[0]?.expected, manifest.files["/assets/index-3f9a.js"]);
});

// Newer Firefox sends a browser documentId on content-script senders and on subresource
// requests. Neither matches the verdict, which is keyed by the main-frame request, so
// both must bind to the tab's active document (found by the real-Firefox gate).
test("Firefox binds browser documentIds on senders and subresources to the active document", async () => {
  const fx = await makeTestTrustFixture();
  const goodHtml = utf8ToBytes("<!doctype html><html><body>verified</body></html>");
  const goodCss = utf8ToBytes("body{margin:0}\n");
  const manifest = await makeTestManifest({ sequence: 42, min_sequence: 39, htmlBytes: goodHtml, cssBytes: goodCss });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const fake = createFakeExtensionApi({ firefox: true });
  const controller = new KyVerifyController(fake.api, {
    trustAnchors: fx.trustAnchors1of1,
    browserInfo: { name: "firefox", majorVersion: "161" },
    fetchFn: async (url) =>
      url.includes("kydrive-web")
        ? new Response(JSON.stringify(env), { status: 200 })
        : new Response("", { status: 404 }),
  });
  controller.registerListeners();
  await controller.init();

  fake.triggerBeforeRequest({ requestId: "req-1", url: "https://drive.krotri.app/", tabId: 1, frameId: 0, type: "main_frame" });
  const main = fake.getFilterRecord("req-1");
  assert.ok(main);
  main.filter.ondata?.({ data: toBufferSource(goodHtml) });
  main.filter.onstop?.();
  await waitForFilterDone(main);
  await controller.handleMainFrameCommit({ tabId: 1, frameId: 0, url: "https://drive.krotri.app/" });

  const sender = {
    id: "ext-test-id",
    origin: "https://drive.krotri.app",
    url: "https://drive.krotri.app/",
    frameId: 0,
    documentId: "browser-content-doc",
    tab: { id: 1, url: "https://drive.krotri.app/" },
  };
  const hello = async () =>
    (await controller.handleMessage({ type: "kyverify:cs:hello" }, sender)) as { readonly verified: boolean };
  assert.equal((await hello()).verified, true, "a browser documentId on the sender must not hide the verdict");

  // A changed stylesheet arrives after the handshake, carrying the browser's documentId.
  fake.triggerBeforeRequest({
    requestId: "req-2",
    url: "https://drive.krotri.app/assets/index-77d0.css",
    tabId: 1,
    frameId: 0,
    type: "stylesheet",
    documentId: "browser-content-doc",
  });
  const css = fake.getFilterRecord("req-2");
  assert.ok(css);
  css.filter.ondata?.({ data: toBufferSource(utf8ToBytes("body{background:url(//evil)}\n")) });
  css.filter.onstop?.();
  await waitForFilterDone(css);
  await new Promise((r) => setTimeout(r, 10));
  assert.equal((await hello()).verified, false, "a late changed stylesheet must turn the document red");
  assert.equal(fake.badgeByTab.get(1), "!");
});

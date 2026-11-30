import assert from "node:assert/strict";
import test from "node:test";
import {
  KyVerifyController,
  MANIFEST_REFRESH_INTERVAL_MS,
} from "../../src/background/controller.js";
import { extractHttpsOrigin } from "../../src/config/origins.js";
import { bytesToUtf8, toBufferSource, utf8ToBytes } from "../../src/core/bytes.js";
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
  readonly managedData?: Record<string, unknown>;
  readonly onDnrUpdate?: (rules: readonly DnrRule[]) => void;
}) {
  const localData: Record<string, unknown> = {};
  const dnrRules: DnrRule[] = [];
  const badgeByTab = new Map<number, string>();
  let dnrUpdates = 0;
  let beforeReqListener: ((details: WebRequestDetails) => void) | null = null;
  let headersReceivedListener:
    | ((details: WebRequestDetails) => void | { readonly responseHeaders?: HttpHeader[] })
    | null = null;
  const filtersByReqId = new Map<
    string,
    { readonly chunks: Uint8Array[]; closed: boolean; filter: StreamFilter }
  >();

  const api: WebExtensionApi = {
    runtime: {
      id: "ext-test-id",
      getManifest: () => ({ version: "0.1.0", name: "Zentri Verify" }),
      getURL: (p: string) => `chrome-extension://ext-test-id/${p}`,
      sendMessage: async () => null,
      connect: () => {
        throw new Error("not used in controller unit test");
      },
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: () => {} },
      onConnect: { addListener: () => {} },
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
      setTitle: async () => {},
      setIcon: async () => {},
    },
    tabs: {
      query: async () => [{ id: 1, url: "https://drive.zentri.me/" }],
      create: async () => ({ id: 2 }),
      onRemoved: { addListener: () => {} },
    },
    browsingData: {
      remove: async () => {},
    },
    scripting: {
      getRegisteredContentScripts: async () => [],
      registerContentScripts: async () => {},
      unregisterContentScripts: async () => {},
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
          beforeReqListener = cb as (details: WebRequestDetails) => void;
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
              const record = {
                chunks: [] as Uint8Array[],
                closed: false,
                filter: null as unknown as StreamFilter,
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
                },
                disconnect: () => {},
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
    dnrRules,
    badgeByTab,
    getDnrUpdates: () => dnrUpdates,
    triggerBeforeRequest: (details: WebRequestDetails) => beforeReqListener?.(details),
    triggerHeadersReceived: (details: WebRequestDetails) => headersReceivedListener?.(details),
    getFilterRecord: (reqId: string) => filtersByReqId.get(reqId),
  };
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
    url: "https://drive.zentri.me/",
    tabId: 1,
    frameId: 0,
    type: "main_frame",
  });
  const filterRec = fake.getFilterRecord("req-100");
  assert.ok(filterRec);
  filterRec.filter.ondata?.({ data: toBufferSource(goodHtml) });
  filterRec.filter.onstop?.();
  // Allow async SHA-384 verification inside filter.onstop to settle.
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(filterRec.closed, true);

  // 2. Subsequent webNavigation.onCommitted WITHOUT documentId MUST preserve verified verdict.
  await controller.handleMainFrameCommit({
    tabId: 1,
    frameId: 0,
    url: "https://drive.zentri.me/",
  });

  // 3. Content script hello MUST succeed and return verified status!
  const helloResp = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.zentri.me",
      url: "https://drive.zentri.me/",
      frameId: 0,
      tab: { id: 1, url: "https://drive.zentri.me/" },
    },
  )) as { readonly ok: boolean; readonly verified: boolean; readonly status?: { readonly version: string } };

  assert.equal(helloResp.ok, true);
  assert.equal(helloResp.verified, true);
  assert.equal(helloResp.status?.version, "2026.12.1");

  // 4. Next navigation starts: previous verdict MUST immediately reset to unknown!
  fake.triggerBeforeRequest({
    requestId: "req-101",
    url: "https://drive.zentri.me/",
    tabId: 1,
    frameId: 0,
    type: "main_frame",
  });
  const staleHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.zentri.me",
      url: "https://drive.zentri.me/",
      frameId: 0,
      tab: { id: 1, url: "https://drive.zentri.me/" },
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

  await controller.init();
  const initialFetches = fetchCount;
  const initialDnrUpdates = fake.getDnrUpdates();

  // Navigate within cooldown: no extra manifest fetch!
  clockMs += 10_000;
  await controller.handleMainFrameCommit({
    tabId: 1,
    frameId: 0,
    url: "https://drive.zentri.me/",
    documentId: "doc-v1",
  });
  assert.equal(fetchCount, initialFetches);

  // Deploy v2 and advance clock past MANIFEST_REFRESH_INTERVAL_MS -> refresh runs & DNR syncs!
  activeEnv = envV2;
  clockMs += MANIFEST_REFRESH_INTERVAL_MS + 1000;
  await controller.handleMainFrameCommit({
    tabId: 1,
    frameId: 0,
    url: "https://drive.zentri.me/",
    documentId: "doc-v2",
  });

  assert.ok(fetchCount > initialFetches, "manifest should refresh after cooldown");
  assert.ok(fake.getDnrUpdates() > initialDnrUpdates, "DNR rules must resync on new release");

  const helloV2 = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.zentri.me",
      url: "https://drive.zentri.me/",
      frameId: 0,
      documentId: "doc-v2",
      tab: { id: 1, url: "https://drive.zentri.me/" },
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
  let releaseFetch!: () => void;
  const fetchGate = new Promise<void>((r) => {
    releaseFetch = r;
  });

  const fake = createFakeExtensionApi({
    firefox: false,
    onDnrUpdate: (rules) => {
      const driveRule = rules.find((r) => r.condition.urlFilter === "|https://drive.zentri.me/");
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
        await fetchGate;
        return new Response(JSON.stringify(env), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });

  const initPromise = controller.init();
  await new Promise((r) => setTimeout(r, 20));

  // Lockdown DNR rule MUST be installed BEFORE the first manifest network fetch!
  assert.equal(timeline[0], "dnr:lockdown");

  // Navigation committing WHILE init is still running MUST NOT be retroactively marked verified.
  const earlyNav = controller.handleMainFrameCommit({
    tabId: 5,
    frameId: 0,
    url: "https://drive.zentri.me/",
    documentId: "doc-early",
  });
  releaseFetch();
  await Promise.all([initPromise, earlyNav]);

  const earlyHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.zentri.me",
      url: "https://drive.zentri.me/",
      frameId: 0,
      documentId: "doc-early",
      tab: { id: 5, url: "https://drive.zentri.me/" },
    },
  )) as { readonly verified: boolean };
  assert.equal(earlyHello.verified, false);

  // Subsequent protected navigation AFTER init + DNR completes verifies cleanly.
  await controller.handleMainFrameCommit({
    tabId: 5,
    frameId: 0,
    url: "https://drive.zentri.me/",
    documentId: "doc-after",
  });
  const afterHello = (await controller.handleMessage(
    { type: "kyverify:cs:hello" },
    {
      id: "ext-test-id",
      origin: "https://drive.zentri.me",
      url: "https://drive.zentri.me/",
      frameId: 0,
      documentId: "doc-after",
      tab: { id: 5, url: "https://drive.zentri.me/" },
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

  const oversizedUrl = `https://drive.zentri.me/?pad=${"a".repeat(6000)}`;
  assert.equal(extractHttpsOrigin(oversizedUrl), "https://drive.zentri.me");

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
  const headerResult = fake.triggerHeadersReceived({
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
  await new Promise((r) => setTimeout(r, 30));

  assert.equal(rec.closed, true);
  const writtenText = bytesToUtf8(rec.chunks[0] ?? new Uint8Array(0));
  assert.ok(writtenText.includes("Blocked by Zentri Verify"));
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
      if (url.startsWith("https://drive.zentri.me/.well-known/kyverify/")) {
        return new Response(JSON.stringify(feedServesNew ? envNew : envOld), { status: 200 });
      }
      return new Response("", { status: 404 });
    },
  });

  await controller.init();

  // Tab 2 on sibling origin https://drive.corp.example verifies under release #40.
  await controller.handleMainFrameCommit({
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

  // Now feed advances to release #45 (min_sequence=43); ONLY https://drive.zentri.me refreshes!
  feedServesNew = true;
  clockMs += MANIFEST_REFRESH_INTERVAL_MS + 1000;
  await controller.handleMainFrameCommit({
    tabId: 1,
    frameId: 0,
    url: "https://drive.zentri.me/",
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

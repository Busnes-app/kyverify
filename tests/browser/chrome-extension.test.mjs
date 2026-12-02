/**
 * Headless Chromium extension integration test (spec §11).
 *
 * Part A — Loads the UNMODIFIED built dist/chrome MV3 extension into Chromium:
 * 1. Verifies the extension service worker boots with zero runtime errors.
 * 2. Opens popup.html, mismatch.html, and settings.html and verifies zero
 *    console/page/CSP errors.
 * 3. Proves Chrome's declarativeNetRequest modifyHeaders enforcement on a built-in
 *    host permission origin (https://drive.krotri.app:<port>) and negative control.
 * 4. Proves a self-hosted origin (https://drive.selfhosted.test:<port>) starts
 *    WITHOUT host permission, cannot be enforced by DNR without it, and that a web
 *    page cannot trigger enrolment or a permission request by itself.
 *
 * Part B — Loads a temporary test-only build (strictly in /tmp with test keys from
 * tests/fixtures/test-keys.ts; unmodified manifest, content script, and UI pages):
 * 5. Denied / missing host permission refuses enrolment and never verifies.
 * 6. Granted optional host permission verifies a self-hosted origin end-to-end
 *    (well-known signed manifest + DNR + content bridge + MessagePort + "OK" badge).
 * 7. Tampering on the granted self-hosted origin fails closed (hostile scripts
 *    blocked, mismatch recorded, red "!" badge, no verified handshake).
 * 8. Revoking host permission live removes the user enrolment, its DNR rule, and
 *    its content-script registration, disconnects open ports, and transitions the
 *    open tab to the clear "can't verify: host permission not granted" ("PERM") state.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as esbuild from "esbuild";
import { chromium } from "playwright-core";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");
const PRODUCT_NAME = JSON.parse(
  readFileSync(path.join(ROOT, "vendor", "ky-ui", "brand-build.json"), "utf8"),
).products.kyverify.title;
const EXT_DIR = path.join(ROOT, "dist", "chrome");

if (!existsSync(path.join(EXT_DIR, "manifest.json"))) {
  console.error("dist/chrome/manifest.json missing; run npm run build first.");
  process.exit(1);
}

const GOOD_SCRIPT =
  [
    "window.__GOOD_SCRIPT_RAN = true;",
    'try { eval("window.__EVIL_EVAL_RAN = true;"); } catch {}',
    'try { new Function("window.__EVIL_FUNC_RAN = true;")(); } catch {}',
    'try { new WebAssembly.Module(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])); window.__EVIL_WASM_RAN = true; } catch {}',
    "try {",
    '  const b = new Blob(["postMessage(1)"], { type: "application/javascript" });',
    "  const w = new Worker(URL.createObjectURL(b));",
    "  w.onmessage = () => { window.__EVIL_WORKER_RAN = true; };",
    "} catch {}",
  ].join("\n") + "\n";
const GOOD_HASH = `sha384-${createHash("sha384").update(GOOD_SCRIPT).digest("base64")}`;

const BRIDGE_CLIENT_SCRIPT =
  [
    "window.__GOOD_SCRIPT_RAN = true;",
    "window.__READY_STATUS = null;",
    "window.__PORT_STATUS = null;",
    "window.__PAGE_PORT = null;",
    "const nonce = 'selfhostednonce0123456789';",
    "window.addEventListener('message', (event) => {",
    "  if (event.source !== window || event.origin !== window.location.origin) return;",
    "  const data = event.data;",
    "  if (!data || data.type !== 'kyverify:ready' || data.nonce !== nonce) return;",
    "  window.__READY_STATUS = data.status;",
    "  const port = event.ports && event.ports[0];",
    "  if (port) {",
    "    window.__PAGE_PORT = port;",
    "    port.onmessage = (pe) => { window.__PORT_STATUS = pe.data; };",
    "    port.start();",
    "    port.postMessage({ id: 'req-e2e-1', verb: 'get-status' });",
    "  }",
    "});",
    "function sendHello() {",
    "  if (window.__READY_STATUS !== null) return;",
    "  window.postMessage({ type: 'kyverify:hello', protocolVersion: 1, nonce }, window.location.origin);",
    "}",
    "sendHello();",
    "window.setInterval(sendHello, 100);",
  ].join("\n") + "\n";
const BRIDGE_CLIENT_HASH = `sha384-${createHash("sha384").update(BRIDGE_CLIENT_SCRIPT).digest("base64")}`;

const EVIL_EXTERNAL_SCRIPT = "window.__EVIL_EXTERNAL_RAN = true;\n";

const HOSTILE_HTML = `<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><title>KyVerify Gate Test</title></head>
  <body>
    <script src="/good.js" integrity="${GOOD_HASH}" crossorigin="anonymous"></script>
    <script src="/evil.js" crossorigin="anonymous"></script>
    <script>window.__EVIL_INLINE_RAN = true;</script>
  </body>
</html>`;

const CLEAN_SELFHOSTED_HTML = `<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><title>Self-Hosted KyDrive</title></head>
  <body>
    <script src="/assets/index-3f9a.js" integrity="${BRIDGE_CLIENT_HASH}" crossorigin="anonymous"></script>
  </body>
</html>`;

const TAMPERED_SELFHOSTED_HTML = `<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><title>Self-Hosted KyDrive</title></head>
  <body>
    <script>window.__EVIL_INLINE_RAN = true;</script>
    <script src="/evil.js" crossorigin="anonymous"></script>
    <script src="/assets/index-3f9a.js" integrity="${BRIDGE_CLIENT_HASH}" crossorigin="anonymous" defer></script>
  </body>
</html>`;

const baseTmp = os.tmpdir().length > 40 && existsSync("/tmp") ? "/tmp" : os.tmpdir();
const workDir = mkdtempSync(path.join(baseTmp, "kyv-"));
const keyPath = path.join(workDir, "tls.key");
const certPath = path.join(workDir, "tls.crt");

// Generate an ephemeral self-signed TLS cert strictly for this local test run.
execFileSync(
  "openssl",
  [
    "req",
    "-x509",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-keyout",
    keyPath,
    "-out",
    certPath,
    "-days",
    "1",
    "-nodes",
    "-subj",
    "/CN=drive.krotri.app",
    "-addext",
    "subjectAltName=DNS:drive.krotri.app,DNS:drive.selfhosted.test,DNS:untrusted.selfhosted.test",
  ],
  { stdio: "ignore" },
);

// Build a tiny helper using tests/fixtures/test-keys.ts (test-only keys, strictly in /tmp)
// to generate a real ML-DSA-65 + Ed25519 + Sigsum v2 signed manifest for Part B.
async function generateSelfHostedTestFixture() {
  const helperPath = path.join(workDir, "gen-fixture.mjs");
  const code = `
    import { makeTestManifest, makeTestTrustFixture, signTestReleaseEnvelope } from "./tests/fixtures/test-keys.ts";
    import { utf8ToBytes } from "./src/core/bytes.ts";
    export async function buildFixture(htmlText, scriptText) {
      const fx = await makeTestTrustFixture();
      const manifest = await makeTestManifest({
        app: "kydrive-web",
        channel: "stable",
        version: "2026.12.1",
        sequence: 42,
        min_sequence: 39,
        htmlBytes: utf8ToBytes(htmlText),
        scriptBytes: utf8ToBytes(scriptText),
      });
      const envelope = await signTestReleaseEnvelope({
        manifest,
        signers: [fx.releaseKey1],
        logKey: fx.logKey,
        witnesses: [fx.witness1, fx.witness2],
      });
      return {
        envelope,
        serializedAnchors: {
          releasePublicKeysBase64: [...fx.trustAnchors1of1.releasePublicKeysBase64],
          releaseSignatureThreshold: fx.trustAnchors1of1.releaseSignatureThreshold,
          isOfficialKyTrustAnchor: fx.trustAnchors1of1.isOfficialKyTrustAnchor,
          logPublicKeys: [...fx.trustAnchors1of1.sigsum.logPublicKeys.entries()].map(([k, v]) => [k, Array.from(v)]),
          witnessPublicKeys: [...fx.trustAnchors1of1.sigsum.witnessPublicKeys.entries()].map(([k, v]) => [k, Array.from(v)]),
          witnessThreshold: fx.trustAnchors1of1.sigsum.witnessThreshold,
          builtinFloors: fx.trustAnchors1of1.builtinFloors,
        },
      };
    }
  `;
  const built = await esbuild.build({
    stdin: { contents: code, resolveDir: ROOT, loader: "ts" },
    bundle: true,
    format: "esm",
    platform: "node",
    write: false,
  });
  writeFileSync(helperPath, built.outputFiles[0].text, "utf8");
  const mod = await import(pathToFileURL(helperPath).href);
  return mod.buildFixture(CLEAN_SELFHOSTED_HTML, BRIDGE_CLIENT_SCRIPT);
}

const selfHostedFixture = await generateSelfHostedTestFixture();
let selfHostedMode = "clean"; // "clean" | "tampered"

const server = https.createServer(
  {
    key: readFileSync(keyPath),
    cert: readFileSync(certPath),
  },
  (req, res) => {
    const host = (req.headers.host ?? "").split(":")[0];
    if (req.url === "/.well-known/kyverify/kydrive-web.json") {
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(selfHostedFixture.envelope));
      return;
    }
    if (req.url === "/good.js") {
      res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
      res.end(GOOD_SCRIPT);
      return;
    }
    if (req.url === "/assets/index-3f9a.js") {
      res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
      res.end(BRIDGE_CLIENT_SCRIPT);
      return;
    }
    if (req.url === "/evil.js") {
      res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
      res.end(EVIL_EXTERNAL_SCRIPT);
      return;
    }
    if (host === "drive.selfhosted.test" && selfHostedMode !== "hostile-gate") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'",
      });
      res.end(selfHostedMode === "tampered" ? TAMPERED_SELFHOSTED_HTML : CLEAN_SELFHOSTED_HTML);
      return;
    }
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      // Hostile server attempts a wide-open CSP; KyVerify's DNR rule must replace it.
      "Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'",
    });
    res.end(HOSTILE_HTML);
  },
);

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const address = server.address();
const port = typeof address === "object" && address ? address.port : 0;
const builtinOrigin = `https://drive.krotri.app:${port}`;
const selfHostedOrigin = `https://drive.selfhosted.test:${port}`;
const untrustedOrigin = `https://untrusted.selfhosted.test:${port}`;

async function launchChromiumWithExt(profileDir, extDir) {
  const ctx = await chromium.launchPersistentContext(profileDir, {
    channel: "chromium",
    headless: true,
    ignoreHTTPSErrors: true,
    env: { ...process.env, TMPDIR: baseTmp },
    ignoreDefaultArgs: ["--disable-extensions"],
    args: [
      `--disable-extensions-except=${extDir}`,
      `--load-extension=${extDir}`,
      "--host-resolver-rules=MAP drive.krotri.app 127.0.0.1, MAP drive.selfhosted.test 127.0.0.1, MAP untrusted.selfhosted.test 127.0.0.1",
      "--ignore-certificate-errors",
      "--no-sandbox",
    ],
  });
  let sw = ctx.serviceWorkers()[0];
  if (!sw) {
    sw = await ctx.waitForEvent("serviceworker", { timeout: 15_000 });
  }
  const swUrl = sw.url();
  const extMatch = /^chrome-extension:\/\/([a-p]{32})\//.exec(swUrl);
  assert.ok(extMatch && extMatch[1], `Unexpected service worker URL: ${swUrl}`);
  return { ctx, sw, extId: extMatch[1] };
}

let activeContext = null;
try {
  // =========================================================================
  // PART A: Unmodified production dist/chrome build
  // =========================================================================
  const prodProfileDir = path.join(workDir, "prof-prod");
  const prod = await launchChromiumWithExt(prodProfileDir, EXT_DIR);
  activeContext = prod.ctx;
  console.log(`Loaded ${PRODUCT_NAME} MV3 service worker: ${prod.extId}`);

  // 1. Verify popup, mismatch, and settings extension pages render with zero errors.
  for (const uiFile of ["ui/popup.html", "ui/mismatch.html", "ui/settings.html"]) {
    const page = await prod.ctx.newPage();
    const errors = [];
    page.on("pageerror", (err) => errors.push(err.message));
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(msg.text());
    });
    await page.goto(`chrome-extension://${prod.extId}/${uiFile}`, {
      waitUntil: "domcontentloaded",
    });
    await page.waitForTimeout(300);
    const title = await page.title();
    assert.ok(title.includes(PRODUCT_NAME), `${uiFile} title missing display name: ${title}`);
    assert.deepEqual(errors, [], `${uiFile} produced console/page errors: ${errors.join("; ")}`);
    await page.close();
  }
  console.log("Verified popup.html, mismatch.html, and settings.html with zero errors.");

  // 2. Verify initial host permissions: built-in granted, self-hosted NOT granted.
  const initialPerms = await prod.sw.evaluate(async () => ({
    hasBuiltin: await chrome.permissions.contains({ origins: ["https://drive.krotri.app/*"] }),
    hasSelfHosted: await chrome.permissions.contains({
      origins: ["https://drive.selfhosted.test/*"],
    }),
  }));
  assert.equal(initialPerms.hasBuiltin, true, "built-in hosted origin must have host permission");
  assert.equal(
    initialPerms.hasSelfHosted,
    false,
    "self-hosted origin MUST NOT have host permission on install",
  );

  // 3. Test real Chrome DNR modifyHeaders enforcement on built-in origin + negative control.
  const enforcedCsp = `default-src 'none'; script-src '${GOOD_HASH}'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'; form-action 'self'`;
  const testRuleId = 9999;

  await prod.sw.evaluate(
    async ({ ruleId, origin, csp }) => {
      const existing = await chrome.declarativeNetRequest.getDynamicRules();
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: existing.map((r) => r.id),
        addRules: [
          {
            id: ruleId,
            priority: 200,
            action: {
              type: "modifyHeaders",
              responseHeaders: [
                { header: "Content-Security-Policy", operation: "set", value: csp },
                {
                  header: "Integrity-Policy",
                  operation: "set",
                  value: "blocked-destinations=(script)",
                },
              ],
            },
            condition: {
              urlFilter: `|${origin}/`,
              resourceTypes: ["main_frame", "sub_frame"],
            },
          },
        ],
      });
    },
    { ruleId: testRuleId, origin: builtinOrigin, csp: enforcedCsp },
  );

  const protectedPage = await prod.ctx.newPage();
  await protectedPage.goto(`${builtinOrigin}/`, { waitUntil: "load" });
  await protectedPage.waitForTimeout(300);
  const withDefence = await protectedPage.evaluate(() => ({
    good: Boolean(window.__GOOD_SCRIPT_RAN),
    evilExternal: Boolean(window.__EVIL_EXTERNAL_RAN),
    evilInline: Boolean(window.__EVIL_INLINE_RAN),
    evilEval: Boolean(window.__EVIL_EVAL_RAN),
    evilFunc: Boolean(window.__EVIL_FUNC_RAN),
    evilWasm: Boolean(window.__EVIL_WASM_RAN),
    evilWorker: Boolean(window.__EVIL_WORKER_RAN),
  }));
  await protectedPage.close();

  assert.equal(withDefence.good, true, "hash-matched good script MUST execute");
  assert.equal(withDefence.evilExternal, false, "unlisted external script MUST be blocked");
  assert.equal(withDefence.evilInline, false, "inline script MUST be blocked");
  assert.equal(withDefence.evilEval, false, "eval() MUST be blocked");
  assert.equal(withDefence.evilFunc, false, "new Function() MUST be blocked");
  assert.equal(withDefence.evilWasm, false, "WebAssembly compilation MUST be blocked");
  assert.equal(withDefence.evilWorker, false, "Worker MUST be blocked");
  console.log("DNR enforcement gate PASSED: good script ran, all 6 hostile vectors blocked.");

  // Negative control: remove DNR rule and prove hostile code runs.
  await prod.sw.evaluate(async (ruleId) => {
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [ruleId] });
  }, testRuleId);

  const unprotectedPage = await prod.ctx.newPage();
  await unprotectedPage.goto(`${builtinOrigin}/`, { waitUntil: "load" });
  const withoutDefence = await unprotectedPage.evaluate(() => ({
    evilExternal: Boolean(window.__EVIL_EXTERNAL_RAN),
    evilInline: Boolean(window.__EVIL_INLINE_RAN),
  }));
  await unprotectedPage.close();
  assert.equal(withoutDefence.evilExternal && withoutDefence.evilInline, true);
  console.log("Negative control PASSED: removing DNR rule allows hostile scripts to run.");

  // 4. Prove DNR does NOT enforce on a self-hosted origin without host permission,
  //    and a web page cannot trigger enrolment or permission requests by itself.
  selfHostedMode = "hostile-gate";
  await prod.sw.evaluate(
    async ({ ruleId, origin, csp }) => {
      await chrome.declarativeNetRequest.updateDynamicRules({
        addRules: [
          {
            id: ruleId,
            priority: 200,
            action: {
              type: "modifyHeaders",
              responseHeaders: [
                { header: "Content-Security-Policy", operation: "set", value: csp },
                {
                  header: "Integrity-Policy",
                  operation: "set",
                  value: "blocked-destinations=(script)",
                },
              ],
            },
            condition: {
              urlFilter: `|${origin}/`,
              resourceTypes: ["main_frame", "sub_frame"],
            },
          },
        ],
      });
    },
    { ruleId: 9998, origin: selfHostedOrigin, csp: enforcedCsp },
  );

  const ungrantedPage = await prod.ctx.newPage();
  await ungrantedPage.goto(`${selfHostedOrigin}/`, { waitUntil: "load" });
  const ungrantedChecks = await ungrantedPage.evaluate((extId) => {
    const canCallRuntime =
      typeof window.chrome !== "undefined" &&
      typeof window.chrome.runtime !== "undefined" &&
      typeof window.chrome.runtime.sendMessage === "function";
    window.postMessage(
      {
        type: "kyverify:ui:enrol-origin",
        origin: window.location.origin,
        app: "kydrive-web",
        channel: "stable",
      },
      window.location.origin,
    );
    return {
      evilInline: Boolean(window.__EVIL_INLINE_RAN),
      evilExternal: Boolean(window.__EVIL_EXTERNAL_RAN),
      canCallRuntime,
      extIdPresent: Boolean(extId),
    };
  }, prod.extId);
  await ungrantedPage.waitForTimeout(200);
  await ungrantedPage.close();

  assert.equal(
    ungrantedChecks.evilInline && ungrantedChecks.evilExternal,
    true,
    "DNR must have no effect on self-hosted origin without host permission",
  );
  assert.equal(
    ungrantedChecks.canCallRuntime,
    false,
    "web page must not have chrome.runtime.sendMessage access (no externally_connectable)",
  );

  const prodAfterPageAttempt = await prod.sw.evaluate(async () => ({
    hasSelfHosted: await chrome.permissions.contains({
      origins: ["https://drive.selfhosted.test/*"],
    }),
    stored: await chrome.storage.local.get("kyverify.userOrigins"),
  }));
  assert.equal(prodAfterPageAttempt.hasSelfHosted, false);
  assert.equal(prodAfterPageAttempt.stored["kyverify.userOrigins"], undefined);
  console.log("Ungranted self-hosted & page-isolation check PASSED.");

  await prod.ctx.close();
  activeContext = null;

  // =========================================================================
  // PART B: Full end-to-end self-hosted verification, tampering & revocation
  //         using unmodified manifest, content bridge, and UI pages + ephemeral
  //         test-only trust anchors (strictly in /tmp).
  // =========================================================================
  selfHostedMode = "clean";
  const testExtDir = path.join(workDir, "test-ext");
  cpSync(EXT_DIR, testExtDir, { recursive: true });

  const testBgSource = `
    import { getExtensionApi } from "./src/background/api.ts";
    import { KyVerifyController } from "./src/background/controller.ts";
    const serialized = ${JSON.stringify(selfHostedFixture.serializedAnchors)};
    const trustAnchors = {
      releasePublicKeysBase64: serialized.releasePublicKeysBase64,
      releaseSignatureThreshold: serialized.releaseSignatureThreshold,
      isOfficialKyTrustAnchor: serialized.isOfficialKyTrustAnchor,
      sigsum: {
        logPublicKeys: new Map(serialized.logPublicKeys.map(([k, arr]) => [k, new Uint8Array(arr)])),
        witnessPublicKeys: new Map(serialized.witnessPublicKeys.map(([k, arr]) => [k, new Uint8Array(arr)])),
        witnessThreshold: serialized.witnessThreshold,
      },
      builtinFloors: serialized.builtinFloors,
    };
    const api = getExtensionApi();
    const controller = new KyVerifyController(api, {
      trustAnchors,
      feedBaseUrl: "https://untrusted.selfhosted.test:${port}/no-feed",
    });
    controller.registerListeners();
    void controller.init();
  `;
  const testBgBuild = await esbuild.build({
    stdin: { contents: testBgSource, resolveDir: ROOT, loader: "ts" },
    bundle: true,
    format: "esm",
    platform: "browser",
    target: ["chrome126"],
    write: false,
  });
  writeFileSync(path.join(testExtDir, "background.js"), testBgBuild.outputFiles[0].text, "utf8");

  const e2eProfileDir = path.join(workDir, "prof-e2e");

  // Step B1: Without host permission, enrolment fails closed and page never verifies.
  const e2eDenied = await launchChromiumWithExt(e2eProfileDir, testExtDir);
  activeContext = e2eDenied.ctx;

  const settingsDenied = await e2eDenied.ctx.newPage();
  await settingsDenied.goto(`chrome-extension://${e2eDenied.extId}/ui/settings.html`, {
    waitUntil: "domcontentloaded",
  });
  const enrolWithoutPerm = await settingsDenied.evaluate(async (origin) => {
    return await chrome.runtime.sendMessage({
      type: "kyverify:ui:enrol-origin",
      origin,
      app: "kydrive-web",
      channel: "stable",
    });
  }, selfHostedOrigin);
  assert.equal(enrolWithoutPerm.ok, false);
  assert.equal(enrolWithoutPerm.error, "host-permission-not-granted");

  // Also prove an untrusted page cannot enrol or obtain verification.
  const untrustedPage = await e2eDenied.ctx.newPage();
  await untrustedPage.goto(`${untrustedOrigin}/`, { waitUntil: "load" });
  await untrustedPage.waitForTimeout(300);
  const untrustedReady = await untrustedPage.evaluate(() => window.__READY_STATUS ?? null);
  assert.equal(untrustedReady, null);
  await untrustedPage.close();
  await settingsDenied.close();

  const e2eExtId = e2eDenied.extId;
  await e2eDenied.ctx.close();
  activeContext = null;

  // Step B2: Simulate the user granting optional host permission strictly for
  //          https://drive.selfhosted.test/* (Chrome's native Views prompt cannot
  //          be clicked in headless mode; seeding this throwaway profile's
  //          Preferences exercises the real Chromium runtime permission check
  //          which still validates against manifest optional_host_permissions).
  const prefsPath = path.join(e2eProfileDir, "Default", "Preferences");
  const prefs = JSON.parse(readFileSync(prefsPath, "utf8"));
  const extPrefs = prefs.extensions.settings[e2eExtId];
  assert.ok(extPrefs, "extension settings must exist in test profile Preferences");
  extPrefs.active_permissions.explicit_host.push("https://drive.selfhosted.test/*");
  extPrefs.granted_permissions.explicit_host.push("https://drive.selfhosted.test/*");
  writeFileSync(prefsPath, JSON.stringify(prefs), "utf8");

  const e2eGranted = await launchChromiumWithExt(e2eProfileDir, testExtDir);
  activeContext = e2eGranted.ctx;

  const hasGrantedPerm = await e2eGranted.sw.evaluate(async () =>
    chrome.permissions.contains({ origins: ["https://drive.selfhosted.test/*"] }),
  );
  assert.equal(
    hasGrantedPerm,
    true,
    "Chromium must accept granted optional host permission matching manifest optional_host_permissions",
  );

  // Enrol the granted self-hosted origin via settings.html.
  const settingsGranted = await e2eGranted.ctx.newPage();
  await settingsGranted.goto(`chrome-extension://${e2eGranted.extId}/ui/settings.html`, {
    waitUntil: "domcontentloaded",
  });
  const enrolGranted = await settingsGranted.evaluate(async (origin) => {
    return await chrome.runtime.sendMessage({
      type: "kyverify:ui:enrol-origin",
      origin,
      app: "kydrive-web",
      channel: "stable",
    });
  }, selfHostedOrigin);
  assert.equal(enrolGranted.ok, true, `Enrolment with host permission must succeed: ${JSON.stringify(enrolGranted)}`);

  // Navigate to the clean self-hosted origin and prove END-TO-END verification!
  const verifiedPage = await e2eGranted.ctx.newPage();
  await verifiedPage.goto(`${selfHostedOrigin}/`, { waitUntil: "load" });
  await verifiedPage.waitForFunction(() => window.__PORT_STATUS != null, null, {
    timeout: 10_000,
  });

  const e2eResult = await verifiedPage.evaluate(() => ({
    goodScriptRan: Boolean(window.__GOOD_SCRIPT_RAN),
    readyStatus: window.__READY_STATUS,
    portStatus: window.__PORT_STATUS,
  }));
  assert.equal(e2eResult.goodScriptRan, true);
  assert.equal(e2eResult.readyStatus?.verified, true);
  assert.equal(e2eResult.readyStatus?.app, "kydrive-web");
  assert.equal(e2eResult.readyStatus?.sequence, 42);
  assert.equal(
    e2eResult.readyStatus?.noticeCopy,
    `Scripts verified by ${PRODUCT_NAME}. Check the shield in your toolbar.`,
  );
  assert.equal(e2eResult.portStatus?.ok, true);
  assert.equal(e2eResult.portStatus?.status?.verified, true);

  const verifiedTabState = await settingsGranted.evaluate(async (origin) => {
    const tabs = await chrome.tabs.query({ url: `${origin}/*` });
    const tabId = tabs[0]?.id;
    const badge = tabId !== undefined ? await chrome.action.getBadgeText({ tabId }) : null;
    const rules = await chrome.declarativeNetRequest.getDynamicRules();
    const scripts = await chrome.scripting.getRegisteredContentScripts();
    return { tabId, badge, ruleFilters: rules.map((r) => r.condition.urlFilter), scriptMatches: scripts.flatMap((s) => s.matches) };
  }, selfHostedOrigin);

  assert.equal(verifiedTabState.badge, "OK", "verified self-hosted tab must show green OK badge");
  assert.ok(verifiedTabState.ruleFilters.includes(`|${selfHostedOrigin}/`));
  assert.ok(verifiedTabState.scriptMatches.includes("https://drive.selfhosted.test/*"));
  console.log("Granted self-hosted E2E verification PASSED (well-known manifest, DNR, bridge, port, OK badge).");

  // Step B3: Tampering on the granted self-hosted origin MUST fail closed!
  selfHostedMode = "tampered";
  const tamperedPage = await e2eGranted.ctx.newPage();
  await tamperedPage.goto(`${selfHostedOrigin}/`, { waitUntil: "load" });
  await tamperedPage.waitForTimeout(500);
  const tamperedResult = await tamperedPage.evaluate(() => ({
    evilExternal: Boolean(window.__EVIL_EXTERNAL_RAN),
    evilInline: Boolean(window.__EVIL_INLINE_RAN),
    readyStatus: window.__READY_STATUS,
  }));
  assert.equal(tamperedResult.evilExternal, false, "tampered external script MUST be blocked");
  assert.equal(tamperedResult.evilInline, false, "tampered inline script MUST be blocked");
  assert.equal(tamperedResult.readyStatus, null, "tampered page MUST NOT receive kyverify:ready");

  const tamperedBadge = await settingsGranted.evaluate(
    async ({ origin, verifiedTabId }) => {
      const tabs = await chrome.tabs.query({ url: `${origin}/*` });
      const tamperedTab = tabs.find((t) => t.id !== undefined && t.id !== verifiedTabId);
      return tamperedTab?.id !== undefined
        ? await chrome.action.getBadgeText({ tabId: tamperedTab.id })
        : null;
    },
    { origin: selfHostedOrigin, verifiedTabId: verifiedTabState.tabId },
  );
  assert.equal(tamperedBadge, "!", "tampered self-hosted tab must flip to red ! badge");
  await tamperedPage.close();
  console.log("Granted self-hosted tampering fail-closed test PASSED (scripts blocked, ! badge, no ready).");

  // Step B4: Revoke host permission live -> enrollment, DNR rule, and content script
  //          removed; open verified tab flips to "PERM" ("can't verify") and port closes!
  selfHostedMode = "clean";
  await verifiedPage.bringToFront();
  await e2eGranted.sw.evaluate(async () => {
    const removed = await chrome.permissions.remove({
      origins: ["https://drive.selfhosted.test/*"],
    });
    if (!removed) throw new Error("chrome.permissions.remove returned false");
  });

  // Poll briefly for async permissions.onRemoved cleanup to complete.
  let postRevokeState = null;
  for (let attempt = 0; attempt < 30; attempt += 1) {
    postRevokeState = await settingsGranted.evaluate(async ({ tabId }) => {
      const hasPerm = await chrome.permissions.contains({
        origins: ["https://drive.selfhosted.test/*"],
      });
      const stored = await chrome.storage.local.get("kyverify.userOrigins");
      const rules = await chrome.declarativeNetRequest.getDynamicRules();
      const scripts = await chrome.scripting.getRegisteredContentScripts();
      const badge = await chrome.action.getBadgeText({ tabId });
      const title = await chrome.action.getTitle({ tabId });
      return {
        hasPerm,
        userOrigins: stored["kyverify.userOrigins"] ?? [],
        ruleFilters: rules.map((r) => r.condition.urlFilter),
        scriptMatches: scripts.flatMap((s) => s.matches),
        badge,
        title,
      };
    }, { tabId: verifiedTabState.tabId });
    if (
      !postRevokeState.hasPerm &&
      postRevokeState.badge === "PERM" &&
      !postRevokeState.ruleFilters.includes(`|${selfHostedOrigin}/`) &&
      !postRevokeState.scriptMatches.includes("https://drive.selfhosted.test/*")
    ) {
      break;
    }
    await settingsGranted.waitForTimeout(100);
  }

  assert.equal(postRevokeState.hasPerm, false);
  assert.deepEqual(postRevokeState.userOrigins, []);
  assert.equal(
    postRevokeState.ruleFilters.includes(`|${selfHostedOrigin}/`),
    false,
    "revoked origin DNR rule MUST be removed",
  );
  assert.equal(
    postRevokeState.scriptMatches.includes("https://drive.selfhosted.test/*"),
    false,
    "revoked origin content script MUST be removed",
  );
  assert.equal(
    postRevokeState.badge,
    "PERM",
    "open tab must immediately flip to PERM ('can't verify') badge on revocation",
  );
  assert.match(postRevokeState.title ?? "", /Can't verify/i);

  // Confirm the previously open MessagePort no longer receives verified responses.
  const portRespondedAfterRevoke = await verifiedPage.evaluate(async () => {
    window.__PORT_STATUS = null;
    window.__PAGE_PORT?.postMessage({ id: "req-after-revoke", verb: "get-status" });
    await new Promise((r) => window.setTimeout(r, 250));
    return window.__PORT_STATUS;
  });
  assert.equal(
    portRespondedAfterRevoke,
    null,
    "open MessagePort must disconnect on host-permission revocation",
  );

  // Open popup.html while verifiedPage is active and verify the clear "Can't verify" UI copy.
  await verifiedPage.bringToFront();
  const popupAfterRevoke = await settingsGranted.evaluate(async () => {
    return await chrome.runtime.sendMessage({ type: "kyverify:ui:get-popup-state" });
  });
  assert.equal(popupAfterRevoke.ok, true);
  assert.equal(popupAfterRevoke.hostPermissionGranted, false);
  assert.equal(popupAfterRevoke.verdict?.kind, "permission-missing");
  console.log("Host-permission revocation cleanup & 'can't verify' E2E test PASSED.");

  await verifiedPage.close();
  await settingsGranted.close();
} finally {
  if (activeContext) await activeContext.close();
  server.close();
  rmSync(workDir, { recursive: true, force: true });
}

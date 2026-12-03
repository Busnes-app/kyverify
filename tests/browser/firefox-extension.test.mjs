/**
 * Desktop Firefox extension gate (spec §11 "Firefox"), driven over WebDriver
 * (geckodriver), with no extra dependencies.
 *
 * A test-only build (test keys from tests/fixtures/test-keys.ts, in a temp dir) is
 * installed as a temporary add-on. On an enrolled origin:
 * 1. A page whose document, script, style, font and wasm all match the signed manifest
 *    verifies: handshake, green badge, every resource served.
 * 2. Changing the bytes of any one of those (document, script, style, font, wasm) is
 *    caught by filterResponseData: a hash-mismatch record for that path, a red badge and
 *    no handshake. So the filter fires on each enrolled response type.
 * 3. A worker and an unlisted script are refused and turn the tab red.
 *
 * Needs Firefox where geckodriver finds it (or FIREFOX_BIN, the executable's path) and
 * GECKODRIVER (or `geckodriver` on PATH).
 * The test build differs from the store build only in its trust anchors, its feed URL and
 * one install-time host permission for the test origin (Firefox can't click a permission
 * prompt headless).
 */

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as esbuild from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");
const EXT_DIR = path.join(ROOT, "dist", "firefox");
if (!existsSync(path.join(EXT_DIR, "manifest.json"))) {
  console.error("dist/firefox/manifest.json missing; run npm run build first.");
  process.exit(1);
}
// geckodriver finds Firefox itself unless FIREFOX_BIN names the executable.
const FIREFOX = process.env.FIREFOX_BIN;
const GECKODRIVER = process.env.GECKODRIVER ?? "geckodriver";

const sri = (b) => `sha384-${createHash("sha384").update(b).digest("base64")}`;

// The page's own (listed) script: handshake, fetch the listed wasm, and optional
// hostile attempts selected by ?v=.
const SCRIPT = `
window.__GOOD_SCRIPT_RAN = true;
window.__READY_STATUS = null;
const nonce = "firefoxgatenonce0123456789";
window.addEventListener("message", (e) => {
  if (e.source !== window || e.data?.type !== "kyverify:ready" || e.data.nonce !== nonce) return;
  window.__READY_STATUS = e.data.status;
  const port = e.ports[0];
  if (port) {
    window.__PAGE_PORT = port;
    port.onmessage = (pe) => { window.__PORT_STATUS = pe.data; };
    port.start();
  }
});
const hello = () => window.__READY_STATUS === null &&
  window.postMessage({ type: "kyverify:hello", protocolVersion: 1, nonce }, location.origin);
hello();
setInterval(hello, 100);
fetch("/assets/app.wasm").then((r) => r.arrayBuffer()).then((b) => { window.__WASM_BYTES = b.byteLength; }, () => { window.__WASM_BYTES = -1; });
const v = new URLSearchParams(location.search).get("v");
try {
  if (v === "worker") new Worker("/assets/w.js");
  if (v === "unlisted") { const s = document.createElement("script"); s.src = "/assets/extra.js"; document.head.appendChild(s); }
} catch {}
`;
const CSS = "@font-face { font-family: k; src: url(/assets/font.woff2); }\nbody { font-family: k; }\n";
const FONT = Buffer.from("wOF2-test-font-bytes");
const WASM = Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]);
const HTML = `<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><title>Firefox gate</title>
    <link rel="stylesheet" href="/assets/index-77d0.css" integrity="${sri(CSS)}" crossorigin="anonymous">
  </head>
  <body>
    <p>ok</p>
    <script src="/assets/index-3f9a.js" integrity="${sri(SCRIPT)}" crossorigin="anonymous"></script>
  </body>
</html>
`;
const FILES = {
  "/assets/index-3f9a.js": [SCRIPT, "text/javascript"],
  "/assets/index-77d0.css": [CSS, "text/css"],
  "/assets/font.woff2": [FONT, "font/woff2"],
  "/assets/app.wasm": [WASM, "application/wasm"],
};

const workDir = mkdtempSync(path.join(os.tmpdir(), "kyvff-"));
const keyPath = path.join(workDir, "tls.key");
const certPath = path.join(workDir, "tls.crt");
execFileSync("openssl", [
  "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
  "-keyout", keyPath, "-out", certPath, "-days", "1", "-nodes",
  "-subj", "/CN=drive.selfhosted.test",
  "-addext", "subjectAltName=DNS:drive.selfhosted.test",
], { stdio: "ignore" });

// Signed TEST-ONLY envelope for this page.
const helperSrc = `
  import { makeTestTrustFixture, signTestReleaseEnvelope } from "./tests/fixtures/test-keys.ts";
  export async function build(m) {
    const fx = await makeTestTrustFixture();
    const envelope = await signTestReleaseEnvelope({ manifest: m, signers: [fx.releaseKey1], logKey: fx.logKey, witnesses: [fx.witness1, fx.witness2] });
    const a = fx.trustAnchors1of1;
    return { envelope, anchors: {
      releasePublicKeysBase64: [...a.releasePublicKeysBase64], releaseSignatureThreshold: a.releaseSignatureThreshold,
      isOfficialKyTrustAnchor: a.isOfficialKyTrustAnchor, builtinFloors: a.builtinFloors, witnessThreshold: a.sigsum.witnessThreshold,
      logPublicKeys: [...a.sigsum.logPublicKeys].map(([k, v]) => [k, Array.from(v)]),
      witnessPublicKeys: [...a.sigsum.witnessPublicKeys].map(([k, v]) => [k, Array.from(v)]),
    } };
  }`;
const helper = await esbuild.build({ stdin: { contents: helperSrc, resolveDir: ROOT, loader: "ts" }, bundle: true, format: "esm", platform: "node", write: false });
writeFileSync(path.join(workDir, "helper.mjs"), helper.outputFiles[0].text);
const scriptHash = sri(SCRIPT);
const { envelope, anchors } = await (await import(pathToFileURL(path.join(workDir, "helper.mjs")).href)).build({
  type: "kyverify-release/1",
  app: "kydrive-web",
  version: "2026.12.1",
  channel: "stable",
  sequence: 42,
  min_sequence: 39,
  source: { repo: "Busnes-app/kydrive-server", commit: "0123456789abcdef0123456789abcdef01234567" },
  documents: { "/index.html": sri(HTML) },
  files: Object.fromEntries(Object.entries(FILES).map(([p, [body]]) => [p, sri(body)])),
  csp: `default-src 'none'; script-src '${scriptHash}'; style-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'; form-action 'self'`,
  created: "2026-12-01T10:00:00Z",
});

// The server. `tamper` names the one resource served with changed bytes.
let tamper = null;
const server = https.createServer({ key: readFileSync(keyPath), cert: readFileSync(certPath) }, (req, res) => {
  const url = new URL(req.url ?? "/", "https://x");
  if (url.pathname === "/.well-known/kyverify/kydrive-web.json") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(envelope));
    return;
  }
  if (url.pathname === "/") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'" });
    res.end(tamper === "document" ? HTML.replace("<p>ok</p>", "<p>ok</p><script>window.__EVIL_DOC = true;</script>") : HTML);
    return;
  }
  const file = FILES[url.pathname];
  if (file !== undefined) {
    const changed = tamper !== null && url.pathname.includes(tamper);
    res.writeHead(200, { "Content-Type": file[1] });
    res.end(changed ? Buffer.concat([Buffer.from(file[0]), Buffer.from("/* changed */")]) : file[0]);
    return;
  }
  res.writeHead(200, { "Content-Type": "text/javascript" });
  res.end("window.__EVIL_EXTRA = true; postMessage(1);");
});
await new Promise((r) => server.listen(0, r));
const port = server.address().port;
const origin = `https://drive.selfhosted.test:${port}`;

// Test-only build: test anchors, no feed, an install-time permission for the test host.
const extDir = path.join(workDir, "ext");
cpSync(EXT_DIR, extDir, { recursive: true });
const bg = await esbuild.build({
  stdin: {
    contents: `
      import { getExtensionApi } from "./src/background/api.ts";
      import { KyVerifyController } from "./src/background/controller.ts";
      const s = ${JSON.stringify(anchors)};
      const trustAnchors = {
        releasePublicKeysBase64: s.releasePublicKeysBase64, releaseSignatureThreshold: s.releaseSignatureThreshold,
        isOfficialKyTrustAnchor: s.isOfficialKyTrustAnchor, builtinFloors: s.builtinFloors,
        sigsum: { witnessThreshold: s.witnessThreshold,
          logPublicKeys: new Map(s.logPublicKeys.map(([k, v]) => [k, new Uint8Array(v)])),
          witnessPublicKeys: new Map(s.witnessPublicKeys.map(([k, v]) => [k, new Uint8Array(v)])) },
      };
      const controller = new KyVerifyController(getExtensionApi(), { trustAnchors, feedBaseUrl: "https://drive.selfhosted.test:${port}/no-feed" });
      controller.registerListeners();
      void controller.init();`,
    resolveDir: ROOT,
    loader: "ts",
  },
  bundle: true,
  format: "esm",
  platform: "browser",
  target: ["firefox128"],
  write: false,
});
writeFileSync(path.join(extDir, "background.js"), bg.outputFiles[0].text);
const manifest = JSON.parse(readFileSync(path.join(extDir, "manifest.json"), "utf8"));
manifest.host_permissions.push("https://drive.selfhosted.test/*");
writeFileSync(path.join(extDir, "manifest.json"), JSON.stringify(manifest));
const addonId = manifest.browser_specific_settings.gecko.id;
const uuid = randomUUID();

// WebDriver.
const freePort = await new Promise((r) => {
  const s = net.createServer().listen(0, "127.0.0.1", () => {
    const p = s.address().port;
    s.close(() => r(p));
  });
});
const driver = spawn(GECKODRIVER, ["--port", String(freePort), "--log", "error", "--allow-system-access"], { stdio: "inherit" });
const wd = async (method, p, body) => {
  for (let i = 0; ; i += 1) {
    try {
      const r = await fetch(`http://127.0.0.1:${freePort}${p}`, {
        method,
        headers: { "Content-Type": "application/json" },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
      const j = await r.json();
      if (!r.ok) throw new Error(`${method} ${p}: ${JSON.stringify(j.value)}`);
      return j.value;
    } catch (err) {
      if (i > 50 || !String(err).includes("fetch failed")) throw err;
      await new Promise((r) => setTimeout(r, 100));
    }
  }
};

let session = null;
try {
  session = (
    await wd("POST", "/session", {
      capabilities: {
        alwaysMatch: {
          browserName: "firefox",
          acceptInsecureCerts: true,
          "moz:firefoxOptions": {
            ...(FIREFOX !== undefined ? { binary: FIREFOX } : {}),
            args: ["-headless"],
            prefs: {
              "network.dns.localDomains": "drive.selfhosted.test",
              "extensions.webextensions.uuids": JSON.stringify({ [addonId]: uuid }),
              "extensions.originControls.grantByDefault": true,
              "browser.cache.disk.enable": false,
            },
          },
        },
      },
    })
  ).sessionId;
  const S = `/session/${session}`;
  await wd("POST", `${S}/moz/addon/install`, { path: extDir, temporary: true });
  const ext = `moz-extension://${uuid}`;
  const exec = (script, args = []) => wd("POST", `${S}/execute/async`, { script, args });
  // WebDriver won't navigate to moz-extension: URLs, so open the settings page from the
  // privileged browser context, then script it like any tab.
  const before = await wd("GET", `${S}/window/handles`);
  await wd("POST", `${S}/moz/context`, { context: "chrome" });
  await wd("POST", `${S}/execute/sync`, {
    script: "const w = Services.wm.getMostRecentWindow('navigator:browser'); w.gBrowser.selectedTab = w.gBrowser.addTab(arguments[0], { triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal() });",
    args: [`${ext}/ui/settings.html`],
  });
  await wd("POST", `${S}/moz/context`, { context: "content" });
  await new Promise((r) => setTimeout(r, 1000));
  const extHandle = (await wd("GET", `${S}/window/handles`)).find((h) => !before.includes(h));
  assert.ok(extHandle, "settings tab must open");
  const inExt = async (fn, arg) => {
    await wd("POST", `${S}/window`, { handle: extHandle });
    return exec(`const done = arguments[arguments.length - 1]; (${fn})(arguments[0]).then(done, (e) => done({ error: String(e) }));`, [arg]);
  };

  const enrol = await inExt(
    async (o) => browser.runtime.sendMessage({ type: "kyverify:ui:enrol-origin", origin: o, app: "kydrive-web", channel: "stable" }),
    origin,
  );
  assert.equal(enrol?.ok, true, `enrolment: ${JSON.stringify(enrol)}`);

  const visit = async (query) => {
    const handle = (await wd("POST", `${S}/window/new`, { type: "tab" })).handle;
    await wd("POST", `${S}/window`, { handle });
    await wd("POST", `${S}/url`, { url: `${origin}/${query}` });
    await new Promise((r) => setTimeout(r, 1500));
    // "stillVerified" asks the extension now, over the page's port: a handshake made before
    // a late resource failed must no longer answer as verified.
    const page = await exec(`const done = arguments[0];
      window.__PORT_STATUS = null;
      window.__PAGE_PORT?.postMessage({ id: "gate", verb: "get-status" });
      setTimeout(() => done({ ready: window.__READY_STATUS ?? null, stillVerified: window.__PORT_STATUS?.status?.verified === true,
        good: Boolean(window.__GOOD_SCRIPT_RAN), wasm: window.__WASM_BYTES ?? null, evil: Boolean(window.__EVIL_DOC || window.__EVIL_EXTRA) }), 300);`);
    const ext = await inExt(async (url) => {
      const tab = (await browser.tabs.query({})).find((t) => t.url === url);
      const records = (await browser.storage.local.get("kyverify.mismatchRecords"))["kyverify.mismatchRecords"] ?? [];
      return { badge: tab ? await browser.action.getBadgeText({ tabId: tab.id }) : null, records };
    }, `${origin}/${query}`);
    await wd("POST", `${S}/window`, { handle });
    await wd("DELETE", `${S}/window`);
    await wd("POST", `${S}/window`, { handle: extHandle });
    return { ...page, ...ext };
  };

  // 1. Everything matches: verified.
  const clean = await visit("?case=clean");
  assert.equal(clean.ready?.verified, true, `clean page must verify: ${JSON.stringify(clean)}`);
  assert.equal(clean.stillVerified, true, "the clean page's port must answer as verified");
  assert.equal(clean.good, true);
  assert.equal(clean.wasm, WASM.length);
  assert.equal(clean.badge, "OK");
  console.log("Firefox clean page PASSED: document, script, style, font and wasm verified, handshake, OK badge.");

  // 2. Each response type, changed: the filter catches it.
  const failures = [];
  for (const [type, p] of [
    ["document", "/"],
    ["script", "/assets/index-3f9a.js"],
    ["style", "/assets/index-77d0.css"],
    ["font", "/assets/font.woff2"],
    ["wasm", "/assets/app.wasm"],
  ]) {
    tamper = type === "document" ? "document" : p;
    const r = await visit(`?case=${type}`);
    tamper = null;
    const hit = r.records.some((rec) => rec.kind === "hash-mismatch" && rec.resources.some((x) => x.path === p || (p === "/" && x.path === "/index.html")));
    if (!hit) failures.push(`${type}: no hash-mismatch record for ${p}`);
    if (r.badge !== "!") failures.push(`${type}: badge ${JSON.stringify(r.badge)}, want "!"`);
    if (r.stillVerified) failures.push(`${type}: page still verified`);
    if (r.evil) failures.push(`${type}: changed code ran`);
    if (type === "wasm" && r.wasm === WASM.length + 13) failures.push("wasm: the page got the changed bytes");
  }
  // 3. A worker and an unlisted script.
  for (const v of ["worker", "unlisted"]) {
    const r = await visit(`?v=${v}`);
    if (r.badge !== "!") failures.push(`${v}: badge ${JSON.stringify(r.badge)}, want "!"`);
    if (r.evil) failures.push(`${v}: hostile code ran`);
  }
  assert.deepEqual(failures, [], failures.join("\n"));
  console.log("Firefox filter gate PASSED: changed document, script, style, font and wasm caught; worker and unlisted script refused; tab red.");
} finally {
  if (session !== null) await wd("DELETE", `/session/${session}`).catch(() => {});
  driver.kill();
  server.close();
  rmSync(workDir, { recursive: true, force: true });
}

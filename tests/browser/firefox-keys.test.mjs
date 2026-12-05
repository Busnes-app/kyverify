/**
 * Desktop Firefox key-store gate (design §6, "Key storage"; brief n1205), over WebDriver.
 *
 * The built dist/firefox extension, with one TEST-ONLY change: its background page also leaves
 * the controller's key client on globalThis, reached from the settings page through
 * runtime.getBackgroundPage(). On Firefox the background page itself starts the key worker.
 * It proves, in the real browser:
 * 1. All five key kinds generate in the key worker under the extension CSP.
 * 2. No reply carries a private key, and the device key is non-extractable.
 * 3. A content script's key request does nothing; the page has no key store.
 * 4. Keys are kept apart per (origin, account).
 * 5. The unlock passphrase: set, lock, refused while locked, wrong one refused, unlock.
 * Needs Firefox (or FIREFOX_BIN) and GECKODRIVER, as firefox-extension.test.mjs does.
 */

/* global indexedDB, TextEncoder, crypto, btoa -- these run inside the browser */
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");
const EXT_DIR = path.join(ROOT, "dist", "firefox");
if (!existsSync(path.join(EXT_DIR, "manifest.json"))) {
  console.error("dist/firefox/manifest.json missing; run npm run build first.");
  process.exit(1);
}
const FIREFOX = process.env.FIREFOX_BIN;
const GECKODRIVER = process.env.GECKODRIVER ?? "geckodriver";

const workDir = mkdtempSync(path.join(os.tmpdir(), "kyvffk-"));
const keyPath = path.join(workDir, "tls.key");
const certPath = path.join(workDir, "tls.crt");
execFileSync("openssl", [
  "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
  "-keyout", keyPath, "-out", certPath, "-days", "1", "-nodes", "-subj", "/CN=page.selfhosted.test",
  "-addext", "subjectAltName=DNS:page.selfhosted.test",
], { stdio: "ignore" });
const server = https.createServer({ key: readFileSync(keyPath), cert: readFileSync(certPath) }, (_req, res) => {
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end("<!doctype html><title>page</title><p>page</p>");
});
await new Promise((r) => server.listen(0, r));
const pageUrl = `https://page.selfhosted.test:${server.address().port}/`;

const extDir = path.join(workDir, "ext");
cpSync(EXT_DIR, extDir, { recursive: true });
const bg = await esbuild.build({
  stdin: {
    contents: `
      import { getExtensionApi } from "./src/background/api.ts";
      import { KyVerifyController } from "./src/background/controller.ts";
      const controller = new KyVerifyController(getExtensionApi());
      controller.registerListeners();
      void controller.init();
      globalThis.__keyCore = controller.keyCore;`,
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
// An origin KyVerify doesn't enrol, granted at install so a content script can run there.
manifest.host_permissions.push("https://page.selfhosted.test/*");
writeFileSync(path.join(extDir, "manifest.json"), JSON.stringify(manifest));
const addonId = manifest.browser_specific_settings.gecko.id;
const uuid = randomUUID();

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

const A = { origin: "https://drive.example.com", account: "alice@example.com" };
const B = { origin: "https://drive.other.example", account: "alice@example.com" };
const PASS = "correct horse battery staple";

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
              "network.dns.localDomains": "page.selfhosted.test",
              "extensions.webextensions.uuids": JSON.stringify({ [addonId]: uuid }),
              "extensions.originControls.grantByDefault": true,
            },
          },
        },
      },
    })
  ).sessionId;
  const S = `/session/${session}`;
  await wd("POST", `${S}/moz/addon/install`, { path: extDir, temporary: true });
  const before = await wd("GET", `${S}/window/handles`);
  await wd("POST", `${S}/moz/context`, { context: "chrome" });
  await wd("POST", `${S}/execute/sync`, {
    script: "const w = Services.wm.getMostRecentWindow('navigator:browser'); w.gBrowser.selectedTab = w.gBrowser.addTab(arguments[0], { triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal() });",
    args: [`moz-extension://${uuid}/ui/settings.html`],
  });
  await wd("POST", `${S}/moz/context`, { context: "content" });
  await new Promise((r) => setTimeout(r, 1000));
  const extHandle = (await wd("GET", `${S}/window/handles`)).find((h) => !before.includes(h));
  assert.ok(extHandle, "settings tab must open");
  const inExt = async (fn, arg) => {
    await wd("POST", `${S}/window`, { handle: extHandle });
    return wd("POST", `${S}/execute/async`, {
      script: `const done = arguments[arguments.length - 1]; (${fn})(arguments[0]).then((v) => done(JSON.parse(JSON.stringify(v ?? null))), (e) => done({ thrown: String(e) }));`,
      args: [arg],
    });
  };
  const key = (req) => inExt(async (r) => (await browser.runtime.getBackgroundPage()).__keyCore.call(r), req);
  const ui = (msg) => inExt((m) => browser.runtime.sendMessage(m), msg);
  const dump = () => inExt(async () => {
    const db = await new Promise((resolve, reject) => {
      const r = indexedDB.open("kyverify-keys");
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    const get = (store, fn) => new Promise((resolve) => {
      const r = fn(db.transaction(store).objectStore(store));
      r.onsuccess = () => resolve(r.result);
    });
    const device = await get("meta", (s) => s.get("device"));
    const out = [];
    for (const r of await get("keys", (s) => s.getAll())) {
      const aad = new TextEncoder().encode(JSON.stringify(["kyverify-key/1", r.origin, r.account, r.id, r.kind, r.publicKey]));
      const pt = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: r.iv, additionalData: aad }, device, r.ct));
      out.push({ id: r.id, kind: r.kind, locked: r.locked, extractable: device.extractable,
        hex: Array.from(pt, (b) => b.toString(16).padStart(2, "0")).join(""), b64: btoa(String.fromCharCode(...pt)) });
    }
    db.close();
    return out;
  });

  // 1. Every kind generates in the worker.
  const replies = [];
  const ids = {};
  for (const kind of ["hybridsig", "xwing", "age", "openpgp", "olm"]) {
    const r = await key({ op: "generate", ...A, kind, ...(kind === "openpgp" ? { userId: { name: "Alice", email: "alice@example.com" } } : {}) });
    assert.equal(r?.ok, true, `${kind}: ${JSON.stringify(r)}`);
    ids[kind] = r.id;
    replies.push(r);
  }
  const sig = await key({ op: "sign", ...A, id: ids.hybridsig, label: "kyverify-test-v1", message: "aGVsbG8=" });
  assert.equal(sig.ok, true, JSON.stringify(sig));
  assert.equal(Buffer.from(sig.signature, "base64").length, 16 + 3309 + 64); // tag, ML-DSA-65, Ed25519
  replies.push(sig, await key({ op: "list", ...A }));
  console.log("Firefox: hybridsig, X-Wing, age, OpenPGP v6 and Olm keys generated in the key worker; hybridsig signed.");

  // 2. No reply held a private key.
  const secrets = await dump();
  assert.equal(secrets.length, 5);
  assert.equal(secrets[0].extractable, false);
  const seen = JSON.stringify(replies);
  for (const s of secrets) {
    const head = Buffer.from(s.b64, "base64").subarray(0, 32).toString("base64");
    assert.equal(seen.includes(s.hex) || seen.includes(s.b64) || seen.includes(head), false, `a reply carried the ${s.kind} private key`);
  }
  console.log("Firefox: replies carry public keys and signatures only; the device key is non-extractable.");

  // 3. A content script can't reach the key worker.
  const tab = (await wd("POST", `${S}/window/new`, { type: "tab" })).handle;
  await wd("POST", `${S}/window`, { handle: tab });
  await wd("POST", `${S}/url`, { url: pageUrl });
  const pageSees = await wd("POST", `${S}/execute/async`, {
    script: "const done = arguments[0]; indexedDB.databases().then((d) => done(d.map((x) => x.name)));",
    args: [],
  });
  assert.equal(pageSees.includes("kyverify-keys"), false);
  const fromContent = await inExt(async ({ url, attempt }) => {
    const t = (await browser.tabs.query({ url })).at(0);
    const [r] = await browser.scripting.executeScript({ target: { tabId: t.id }, func: (m) => browser.runtime.sendMessage(m).catch((e) => String(e)), args: [attempt] });
    return r.result ?? null;
  }, { url: pageUrl, attempt: { target: "kyverify:keycore", request: { op: "generate", ...A, kind: "age" } } });
  assert.notEqual(fromContent?.ok, true, JSON.stringify(fromContent));
  const fromPage = await ui({ target: "kyverify:keycore", request: { op: "generate", ...A, kind: "age" } });
  assert.notEqual(fromPage?.ok, true, JSON.stringify(fromPage));
  await new Promise((r) => setTimeout(r, 3000));
  assert.equal((await key({ op: "list", ...A })).keys.length, 5, "a content script or page created a key");
  console.log("Firefox: a content script's and an extension page's key requests are refused; the page has no key store.");

  // 4. Per (origin, account).
  assert.deepEqual(await key({ op: "sign", ...B, id: ids.hybridsig, label: "kyverify-test-v1", message: "eA==" }), { ok: false, error: "not-found" });
  assert.deepEqual((await key({ op: "list", ...B })).keys, []);
  console.log("Firefox: another origin can't see or use a key.");

  // 5. The unlock passphrase.
  assert.deepEqual(await ui({ type: "kyverify:ui:keys-set-passphrase", passphrase: PASS }), { ok: true });
  for (const s of await dump()) {
    assert.equal(s.locked, true);
    assert.equal(s.hex.includes(secrets.find((o) => o.id === s.id).hex), false, "the device key alone must not open a key once a passphrase is set");
  }
  assert.deepEqual(await ui({ type: "kyverify:ui:keys-lock" }), { ok: true });
  assert.deepEqual(await ui({ type: "kyverify:ui:keys-status" }), { ok: true, passphraseSet: true, unlocked: false, required: false });
  assert.deepEqual(await key({ op: "sign", ...A, id: ids.hybridsig, label: "kyverify-test-v1", message: "eA==" }), { ok: false, error: "locked" });
  assert.deepEqual(await ui({ type: "kyverify:ui:keys-unlock", passphrase: "wrong horse battery staple" }), { ok: false, error: "bad-passphrase" });
  assert.deepEqual(await ui({ type: "kyverify:ui:keys-unlock", passphrase: PASS }), { ok: true });
  assert.equal((await key({ op: "sign", ...A, id: ids.hybridsig, label: "kyverify-test-v1", message: "eA==" })).ok, true);
  console.log("Firefox: passphrase set, lock, locked keys refused, wrong passphrase refused, unlock works.");
  console.log("Firefox key-store gate PASSED.");
} finally {
  if (session !== null) await wd("DELETE", `/session/${session}`).catch(() => {});
  driver.kill();
  server.close();
  rmSync(workDir, { recursive: true, force: true });
}

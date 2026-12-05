/**
 * Headless Chromium key-store gate (design §6, "Key storage"; brief n1205).
 *
 * The built dist/chrome extension, with one TEST-ONLY change: its background also leaves the
 * controller's key client on globalThis, so this test can make the requests part (b)'s device
 * link will make. Everything else (offscreen document, key worker, wasm, IndexedDB, settings
 * page) is the shipped code. It proves:
 * 1. All five key kinds generate in the key worker under the extension CSP ('wasm-unsafe-eval').
 * 2. No reply to the background carries a private key; the offscreen document owns the worker.
 * 3. A content script or an extension page can't use the key worker: their requests do nothing.
 * 4. Keys are kept apart per (origin, account).
 * 5. The unlock passphrase: set, lock (the offscreen document closes), refused while locked,
 *    wrong passphrase refused, unlock; with it set, the device key alone opens no key.
 */

/* global indexedDB, TextEncoder, crypto, btoa, atob, document -- these run inside the browser */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";
import { chromium } from "playwright-core";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");
const EXT_DIR = path.join(ROOT, "dist", "chrome");
if (!existsSync(path.join(EXT_DIR, "manifest.json"))) {
  console.error("dist/chrome/manifest.json missing; run npm run build first.");
  process.exit(1);
}

const workDir = mkdtempSync(path.join(os.tmpdir(), "kyvkeys-"));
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
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;
const pageUrl = `https://page.selfhosted.test:${port}/`;

// TEST-ONLY background: the shipped controller, plus its key client on globalThis.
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
  target: ["chrome126"],
  write: false,
});
writeFileSync(path.join(extDir, "background.js"), bg.outputFiles[0].text);
// An origin KyVerify doesn't enrol, granted at install so a content script can run there.
const manifest = JSON.parse(readFileSync(path.join(extDir, "manifest.json"), "utf8"));
manifest.host_permissions.push("https://page.selfhosted.test/*");
writeFileSync(path.join(extDir, "manifest.json"), JSON.stringify(manifest));

const A = { origin: "https://drive.example.com", account: "alice@example.com" };
const B = { origin: "https://drive.other.example", account: "alice@example.com" };
const PASS = "correct horse battery staple";

/** Runs in an extension page: every stored private key, opened with the device key alone. */
async function dumpSecrets() {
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
  const recs = await get("keys", (s) => s.getAll());
  const out = [];
  for (const r of recs) {
    const aad = new TextEncoder().encode(JSON.stringify(["kyverify-key/1", r.origin, r.account, r.id, r.kind, r.publicKey]));
    const pt = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: r.iv, additionalData: aad }, device, r.ct));
    out.push({ id: r.id, kind: r.kind, locked: r.locked, extractable: device.extractable,
      hex: Array.from(pt, (b) => b.toString(16).padStart(2, "0")).join(""), b64: btoa(String.fromCharCode(...pt)) });
  }
  db.close();
  return out;
}

const ctx = await chromium.launchPersistentContext(path.join(workDir, "profile"), {
  channel: "chromium",
  headless: true,
  ignoreHTTPSErrors: true,
  ignoreDefaultArgs: ["--disable-extensions"],
  args: [
    `--disable-extensions-except=${extDir}`,
    `--load-extension=${extDir}`,
    "--host-resolver-rules=MAP page.selfhosted.test 127.0.0.1",
    "--ignore-certificate-errors",
    "--no-sandbox",
  ],
});
try {
  const sw = ctx.serviceWorkers()[0] ?? (await ctx.waitForEvent("serviceworker", { timeout: 15_000 }));
  const extId = /^chrome-extension:\/\/([a-p]{32})\//.exec(sw.url())[1];
  const key = (req) => sw.evaluate((r) => globalThis.__keyCore.call(r), req);
  const settings = await ctx.newPage();
  const errors = [];
  settings.on("pageerror", (e) => errors.push(e.message));
  await settings.goto(`chrome-extension://${extId}/ui/settings.html`, { waitUntil: "domcontentloaded" });
  const ui = (msg) => settings.evaluate((m) => chrome.runtime.sendMessage(m), msg);

  // 1. Every kind generates in the worker.
  const replies = [];
  const ids = {};
  for (const kind of ["hybridsig", "xwing", "age", "openpgp", "olm"]) {
    const r = await key({ op: "generate", ...A, kind, ...(kind === "openpgp" ? { userId: { name: "Alice", email: "alice@example.com" } } : {}) });
    assert.equal(r.ok, true, `${kind}: ${JSON.stringify(r)}`);
    ids[kind] = r.id;
    replies.push(r);
  }
  const sig = await key({ op: "sign", ...A, id: ids.hybridsig, label: "kyverify-test-v1", message: btoa("hello") });
  assert.equal(sig.ok, true, JSON.stringify(sig));
  assert.equal(atob(sig.signature).length, 16 + 3309 + 64); // tag, ML-DSA-65, Ed25519
  replies.push(sig, await key({ op: "list", ...A }));
  console.log("Chromium: hybridsig, X-Wing, age, OpenPGP v6 and Olm keys generated in the key worker; hybridsig signed.");

  // 2. The offscreen document owns the worker, and no reply held a private key.
  const contexts = await sw.evaluate(() => chrome.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"] }));
  assert.deepEqual(contexts.map((c) => new URL(c.documentUrl).pathname), ["/offscreen/keys.html"]);
  const secrets = await settings.evaluate(dumpSecrets);
  assert.equal(secrets.length, 5);
  assert.equal(secrets[0].extractable, false, "the device key must be non-extractable");
  const seen = JSON.stringify(replies);
  for (const s of secrets) {
    assert.ok(s.hex.length >= 64, s.kind);
    assert.equal(seen.includes(s.hex) || seen.includes(s.b64), false, `a reply carried the ${s.kind} private key`);
    // and not even a 32-byte piece of it (a seed inside a longer secret)
    assert.equal(seen.includes(btoa(atob(s.b64).slice(0, 32))), false, `a reply carried part of the ${s.kind} key`);
  }
  console.log("Chromium: replies carry public keys and signatures only; the device key is non-extractable.");

  // 3. A content script and an extension page can't reach the key worker.
  const page = await ctx.newPage();
  await page.goto(pageUrl);
  const tabId = await sw.evaluate(async (url) => (await chrome.tabs.query({ url })).at(0)?.id, pageUrl);
  const attempt = { target: "kyverify:keycore", request: { op: "generate", ...A, kind: "age" } };
  const [fromContent] = await sw.evaluate(
    ({ tabId, attempt }) => chrome.scripting.executeScript({ target: { tabId }, world: "ISOLATED", func: (m) => chrome.runtime.sendMessage(m).catch((e) => String(e)), args: [attempt] }),
    { tabId, attempt },
  );
  assert.notEqual(fromContent.result?.ok, true, `content script: ${JSON.stringify(fromContent.result)}`);
  const fromPage = await ui(attempt);
  assert.notEqual(fromPage?.ok, true, `extension page: ${JSON.stringify(fromPage)}`);
  // Give a wrongly accepted request time to finish, then count: nothing was created.
  await settings.waitForTimeout(3000);
  assert.equal((await key({ op: "list", ...A })).keys.length, 5, "a content script or page created a key");
  const pageSees = await page.evaluate(async () => (await indexedDB.databases()).map((d) => d.name));
  assert.equal(pageSees.includes("kyverify-keys"), false);
  console.log("Chromium: a content script's and an extension page's key requests are refused; the page has no key store.");

  // 4. Per (origin, account).
  assert.deepEqual(await key({ op: "sign", ...B, id: ids.hybridsig, label: "kyverify-test-v1", message: btoa("x") }), { ok: false, error: "not-found" });
  assert.deepEqual(await key({ op: "sign", ...A, account: "bob@example.com", id: ids.hybridsig, label: "kyverify-test-v1", message: btoa("x") }), { ok: false, error: "not-found" });
  assert.deepEqual((await key({ op: "list", ...B })).keys, []);
  console.log("Chromium: another origin or account can't see or use a key.");

  // 5. The unlock passphrase, through the settings page's messages.
  assert.deepEqual(await ui({ type: "kyverify:ui:keys-set-passphrase", passphrase: PASS }), { ok: true });
  const locked = await settings.evaluate(dumpSecrets);
  for (const s of locked) {
    assert.equal(s.locked, true);
    const before = secrets.find((o) => o.id === s.id);
    assert.equal(s.hex.includes(before.hex), false, "the device key alone must not open a key once a passphrase is set");
  }
  assert.deepEqual(await ui({ type: "kyverify:ui:keys-lock" }), { ok: true });
  assert.deepEqual(await sw.evaluate(() => chrome.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"] })), [], "lock closes the offscreen document");
  assert.deepEqual(await ui({ type: "kyverify:ui:keys-status" }), { ok: true, passphraseSet: true, unlocked: false, required: false });
  assert.deepEqual(await key({ op: "sign", ...A, id: ids.hybridsig, label: "kyverify-test-v1", message: btoa("x") }), { ok: false, error: "locked" });
  assert.deepEqual(await ui({ type: "kyverify:ui:keys-unlock", passphrase: "wrong horse battery staple" }), { ok: false, error: "bad-passphrase" });
  assert.deepEqual(await ui({ type: "kyverify:ui:keys-unlock", passphrase: PASS }), { ok: true });
  assert.equal((await key({ op: "sign", ...A, id: ids.hybridsig, label: "kyverify-test-v1", message: btoa("x") })).ok, true);
  // The settings page shows it.
  await settings.reload({ waitUntil: "domcontentloaded" });
  await settings.waitForFunction(() => document.getElementById("keys-status")?.textContent !== "");
  assert.match(await settings.textContent("#keys-status"), /unlocked for this session/);
  assert.deepEqual(errors, []);
  console.log("Chromium: passphrase set, lock closes the offscreen document, locked keys refused, wrong passphrase refused, unlock works.");
  console.log("Chromium key-store gate PASSED.");
} finally {
  await ctx.close();
  server.close();
  rmSync(workDir, { recursive: true, force: true });
}

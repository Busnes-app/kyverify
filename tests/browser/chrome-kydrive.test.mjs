/**
 * Headless Chromium KyDrive device-link gate (design §6; brief n1205b).
 *
 * The built dist/chrome extension with one TEST-ONLY change, as in chrome-extension.test.mjs
 * part B: its background trusts test release keys, so a self-hosted KyDrive page verifies.
 * The page, the link page, the content script, the key worker and KyDrive's wasm are the
 * shipped code; KyDrive is the fake in kydrive-fake.mjs. It proves:
 * 1. The link page links a new account: the approval goes with the page's session and CSRF
 *    token, the token exchange with PKCE and KyDrive's origin, and every vault request is
 *    signed by a device key KyDrive verifies. The recovery key is shown once.
 * 2. The page's own JavaScript sees none of it, and the stored record holds the only copy.
 * 3. It offers to remove the page-held device, and removes it and the page's key.
 * 4. With the unlock passphrase set and locked, the link page asks for it, then goes on; a
 *    second link opens the account with its recovery key.
 * 5. Nothing but the background can drive the relay: an extension page's request is refused.
 */

/* global indexedDB, TextEncoder, TextDecoder, crypto, localStorage, document */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { buildFixture, buildTestBackground, fakeKyDrive, pageHtml, USER } from "./kydrive-fake.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");
const EXT_DIR = path.join(ROOT, "dist", "chrome");
if (!existsSync(path.join(EXT_DIR, "manifest.json"))) {
  console.error("dist/chrome/manifest.json missing; run npm run build first.");
  process.exit(1);
}
const PASS = "correct horse battery staple";

const baseTmp = os.tmpdir().length > 40 && existsSync("/tmp") ? "/tmp" : os.tmpdir();
const workDir = mkdtempSync(path.join(baseTmp, "kyvkd-"));
const keyPath = path.join(workDir, "tls.key");
const certPath = path.join(workDir, "tls.crt");
execFileSync("openssl", [
  "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
  "-keyout", keyPath, "-out", certPath, "-days", "1", "-nodes", "-subj", "/CN=drive.selfhosted.test",
  "-addext", "subjectAltName=DNS:drive.selfhosted.test,DNS:other.selfhosted.test",
], { stdio: "ignore" });

const fixture = await buildFixture(ROOT, workDir);
let kd = null;
const server = https.createServer({ key: readFileSync(keyPath), cert: readFileSync(certPath) }, (req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    if (kd?.handle(req, res, Buffer.concat(chunks))) return;
    res.writeHead(404);
    res.end();
  });
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;
const ORIGIN = `https://drive.selfhosted.test:${port}`;
// Another host on the same fake server: a request wrongly sent there would show in its log.
const OTHER = `https://other.selfhosted.test:${port}`;
kd = fakeKyDrive(ORIGIN, fixture.envelope, await pageHtml());

const extDir = path.join(workDir, "ext");
cpSync(EXT_DIR, extDir, { recursive: true });
writeFileSync(path.join(extDir, "background.js"), await buildTestBackground(ROOT, fixture.anchors, ORIGIN, "chrome126"));
// The self-hosted origin's host permission, granted at install (the user's grant).
const manifest = JSON.parse(readFileSync(path.join(extDir, "manifest.json"), "utf8"));
manifest.host_permissions.push("https://drive.selfhosted.test/*");
writeFileSync(path.join(extDir, "manifest.json"), JSON.stringify(manifest));

/** Runs in an extension page: every stored record's plaintext, opened with the device key. */
async function dumpRecords() {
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
    let text = null;
    if (!r.locked) text = new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: r.iv, additionalData: aad }, device, r.ct));
    out.push({ kind: r.kind, origin: r.origin, account: r.account, locked: r.locked, text });
  }
  db.close();
  return out;
}

const ctx = await chromium.launchPersistentContext(path.join(workDir, "profile"), {
  channel: "chromium",
  headless: true,
  ignoreHTTPSErrors: true,
  env: { ...process.env, TMPDIR: baseTmp },
  ignoreDefaultArgs: ["--disable-extensions"],
  args: [
    `--disable-extensions-except=${extDir}`,
    `--load-extension=${extDir}`,
    "--host-resolver-rules=MAP drive.selfhosted.test 127.0.0.1, MAP other.selfhosted.test 127.0.0.1",
    "--ignore-certificate-errors",
    "--no-sandbox",
  ],
});
try {
  const sw = ctx.serviceWorkers()[0] ?? (await ctx.waitForEvent("serviceworker", { timeout: 15_000 }));
  const extId = /^chrome-extension:\/\/([a-p]{32})\//.exec(sw.url())[1];
  const settings = await ctx.newPage();
  await settings.goto(`chrome-extension://${extId}/ui/settings.html`, { waitUntil: "domcontentloaded" });
  const ui = (msg) => settings.evaluate((m) => chrome.runtime.sendMessage(m), msg);
  const enrol = await ui({ type: "kyverify:ui:enrol-origin", origin: ORIGIN, app: "kydrive-web", channel: "stable" });
  assert.equal(enrol.ok, true, JSON.stringify(enrol));

  const page = await ctx.newPage();
  await page.goto(`${ORIGIN}/`, { waitUntil: "load" });
  await page.waitForFunction(() => window.__READY_STATUS?.verified === true, null, { timeout: 15_000 });
  const tabId = await sw.evaluate(async (o) => (await chrome.tabs.query({ url: `${o}/*` })).at(0)?.id, ORIGIN);
  assert.equal(typeof tabId, "number");

  // 1. A new account, through the link page.
  const link = await ctx.newPage();
  const errors = [];
  link.on("pageerror", (e) => errors.push(e.message));
  await link.goto(`chrome-extension://${extId}/ui/link.html?tab=${tabId}`, { waitUntil: "domcontentloaded" });
  await link.waitForSelector("#start-card:not(.hidden)");
  assert.equal(await link.textContent("#origin"), ORIGIN);

  kd.state.stepUp = false;
  await link.click("#start");
  await link.waitForFunction(() => /confirm it's you/.test(document.getElementById("message")?.textContent ?? ""));
  assert.equal(kd.state.spki, null, "no device is linked without step-up");
  kd.state.stepUp = true;

  await link.click("#start");
  await link.waitForSelector("#confirm-card:not(.hidden)", { timeout: 20_000 });
  assert.equal(await link.textContent("#confirm-name"), "alice");
  assert.equal(await link.textContent("#confirm-id"), USER);
  assert.ok(kd.state.spki, "KyDrive holds the device key");
  await link.click("#create");
  await link.waitForSelector("#recovery-card:not(.hidden)", { timeout: 60_000 });
  const recovery = await link.textContent("#recovery-key");
  assert.ok(recovery.length > 20);
  assert.match(await link.textContent("#fingerprint"), /^[0-9a-f]{64}$/);
  assert.match(kd.state.enrolled?.recipient ?? "", /^age1/, "the vault key is enrolled");
  assert.ok(kd.state.recovery, "the recovery copy is registered");
  assert.deepEqual(kd.state.refused, [], `KyDrive refused: ${kd.state.refused.join(", ")}`);
  console.log("Chromium: linked a new KyDrive account; KyDrive verified every device signature.");

  // 2. The page saw nothing, and only the store holds the keys.
  assert.deepEqual(await page.evaluate(() => window.__FETCHES), [], "the page's JavaScript saw a link request");
  const records = await settings.evaluate(dumpRecords);
  assert.equal(records.length, 1);
  assert.equal(records[0].kind, "kydrive");
  assert.equal(records[0].origin, ORIGIN);
  assert.equal(records[0].account, USER);
  const secret = JSON.parse(records[0].text);
  const pageText = await link.evaluate(() => document.body.innerText);
  assert.equal(pageText.includes(secret.p) || pageText.includes(secret.s.slice(0, 40)), false);
  assert.equal(pageText.includes(kd.state.token), false, "the link page never sees the device token");
  console.log("Chromium: the page's JavaScript saw no request; the link page shows no stored secret or token.");

  // 3. The page-held device.
  await link.click("#recovery-done");
  await link.waitForSelector("#page-card:not(.hidden)");
  assert.equal(await link.textContent("#recovery-key"), "", "the recovery key is cleared once saved");
  await link.click("#page-devices button");
  await link.waitForFunction(() => /device is removed/.test(document.getElementById("message")?.textContent ?? ""));
  assert.deepEqual(kd.state.revoked, ["d-page"]);
  assert.equal(await page.evaluate((u) => localStorage.getItem(`kydrive-vault-key:${u}`), USER), null);
  console.log("Chromium: offered and removed the page-held device and the page's key.");

  // 4. Passphrase set and locked: the second link asks for it, then restores with the recovery key.
  assert.deepEqual(await ui({ type: "kyverify:ui:keys-set-passphrase", passphrase: PASS }), { ok: true });
  assert.deepEqual(await ui({ type: "kyverify:ui:keys-lock" }), { ok: true });
  await link.reload({ waitUntil: "domcontentloaded" });
  await link.waitForSelector("#start-card:not(.hidden)");
  await link.click("#start");
  await link.waitForSelector("#confirm-card:not(.hidden)", { timeout: 20_000 });
  assert.equal(await link.isVisible("#restore-form"), true, "an enrolled account asks for its recovery key");
  await link.fill("#recovery-input", recovery);
  await link.click("#restore-form button");
  await link.waitForSelector("#unlock-card:not(.hidden)", { timeout: 20_000 });
  await link.fill("#unlock-input", PASS);
  await link.click("#unlock-form button");
  await link.waitForFunction(() => /^Linked\./.test(document.getElementById("message")?.textContent ?? ""), null, { timeout: 60_000 });
  const after = await settings.evaluate(dumpRecords);
  assert.equal(after.length, 1, "the new link replaced the old record");
  assert.equal(after[0].locked, true);
  assert.deepEqual(kd.state.refused, []);
  console.log("Chromium: a locked store showed the unlock prompt, then the recovery key opened the account.");

  // 5. An extension page can't drive the relay (only the background can).
  const forged = await settings.evaluate(
    ({ tabId, origin }) => chrome.tabs.sendMessage(tabId, { type: "kyverify:bg:fetch", origin, method: "GET", path: "/api/devices", headers: {}, session: true }, { frameId: 0 }),
    { tabId, origin: ORIGIN },
  );
  assert.deepEqual(forged, { ok: false });
  // From the background itself: its own origin is served (control); a request naming another
  // origin than the page's (the tab navigated after the check) is refused and never sent.
  const fromBg = (origin) => sw.evaluate(
    ({ tabId, origin }) => chrome.tabs.sendMessage(tabId, { type: "kyverify:bg:fetch", origin, method: "GET", path: "/api/devices", headers: {}, session: true }, { frameId: 0 }),
    { tabId, origin },
  );
  assert.equal((await fromBg(ORIGIN))?.status, 200);
  const sent = kd.state.log.length;
  assert.deepEqual(await fromBg(OTHER), { ok: false });
  assert.equal(kd.state.log.length, sent, "the refused request reached no server");
  assert.deepEqual(errors, []);
  console.log("Chromium: an extension page's relay request is refused; the background's is pinned to the page's origin.");
  console.log("Chromium KyDrive link gate PASSED.");
} finally {
  await ctx.close();
  server.close();
  rmSync(workDir, { recursive: true, force: true });
}

/**
 * Desktop Firefox KyDrive device-link gate (design §6; brief n1205b), over WebDriver.
 *
 * The built dist/firefox extension with the TEST-ONLY background of firefox-extension.test.mjs
 * (test release keys), against the fake KyDrive in kydrive-fake.mjs. The link steps are sent as
 * the link page sends them; on Firefox the background page runs the key worker, and the
 * relay is Firefox's content script, whose requests must carry the page's origin. It proves:
 * 1. A new account links: KyDrive gets its session and CSRF approval, a PKCE exchange from its
 *    own origin, and verifies every device signature; the recovery key comes back once.
 * 2. The page's JavaScript sees none of it; only the store holds the keys.
 * 3. The page-held device and the page's key are removed.
 * 4. Locked: the step answers `locked` (the link page's unlock prompt), then goes on after
 *    unlock; a second link opens the account with its recovery key.
 * 5. An extension page can't drive the relay.
 * Needs Firefox (or FIREFOX_BIN) and GECKODRIVER, as firefox-extension.test.mjs does.
 */

/* global indexedDB, TextEncoder, TextDecoder, crypto */
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildFixture, buildTestBackground, fakeKyDrive, pageHtml, USER } from "./kydrive-fake.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");
const EXT_DIR = path.join(ROOT, "dist", "firefox");
if (!existsSync(path.join(EXT_DIR, "manifest.json"))) {
  console.error("dist/firefox/manifest.json missing; run npm run build first.");
  process.exit(1);
}
const FIREFOX = process.env.FIREFOX_BIN;
const GECKODRIVER = process.env.GECKODRIVER ?? "geckodriver";
const PASS = "correct horse battery staple";

const workDir = mkdtempSync(path.join(os.tmpdir(), "kyvffd-"));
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
await new Promise((r) => server.listen(0, r));
const ORIGIN = `https://drive.selfhosted.test:${server.address().port}`;
// Another host on the same fake server: a request wrongly sent there would show in its log.
const OTHER = `https://other.selfhosted.test:${server.address().port}`;
kd = fakeKyDrive(ORIGIN, fixture.envelope, await pageHtml());

const extDir = path.join(workDir, "ext");
cpSync(EXT_DIR, extDir, { recursive: true });
writeFileSync(path.join(extDir, "background.js"), await buildTestBackground(ROOT, fixture.anchors, ORIGIN, "firefox128"));
const manifest = JSON.parse(readFileSync(path.join(extDir, "manifest.json"), "utf8"));
manifest.host_permissions.push("https://drive.selfhosted.test/*");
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

let session = null;
try {
  session = (
    await wd("POST", "/session", {
      capabilities: {
        alwaysMatch: {
          browserName: "firefox",
          acceptInsecureCerts: true,
          timeouts: { script: 120_000 },
          "moz:firefoxOptions": {
            ...(FIREFOX !== undefined ? { binary: FIREFOX } : {}),
            args: ["-headless"],
            prefs: {
              "network.dns.localDomains": "drive.selfhosted.test,other.selfhosted.test",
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
    args: [`moz-extension://${uuid}/ui/link.html`],
  });
  await wd("POST", `${S}/moz/context`, { context: "content" });
  await new Promise((r) => setTimeout(r, 1000));
  const extHandle = (await wd("GET", `${S}/window/handles`)).find((h) => !before.includes(h));
  assert.ok(extHandle, "link page tab must open");
  const exec = (script, args = []) => wd("POST", `${S}/execute/async`, { script, args });
  const inExt = async (fn, arg) => {
    await wd("POST", `${S}/window`, { handle: extHandle });
    return exec(`const done = arguments[arguments.length - 1]; (${fn})(arguments[0]).then((v) => done(JSON.parse(JSON.stringify(v ?? null))), (e) => done({ thrown: String(e) }));`, [arg]);
  };
  const ui = (msg) => inExt((m) => browser.runtime.sendMessage(m), msg);

  assert.equal((await ui({ type: "kyverify:ui:enrol-origin", origin: ORIGIN, app: "kydrive-web", channel: "stable" }))?.ok, true);
  const pageHandle = (await wd("POST", `${S}/window/new`, { type: "tab" })).handle;
  await wd("POST", `${S}/window`, { handle: pageHandle });
  await wd("POST", `${S}/url`, { url: `${ORIGIN}/` });
  const inPage = async (script) => {
    await wd("POST", `${S}/window`, { handle: pageHandle });
    return exec(script);
  };
  const ready = await inPage("const done = arguments[0]; const t = Date.now(); (function wait() { if (window.__READY_STATUS || Date.now() - t > 10000) done(window.__READY_STATUS ?? null); else setTimeout(wait, 100); })();");
  assert.equal(ready?.verified, true, "the KyDrive page must verify");
  // Firefox match patterns take no port, so find the tab by URL.
  const tabId = await inExt(async (o) => (await browser.tabs.query({})).find((t) => t.url?.startsWith(`${o}/`))?.id, ORIGIN);
  assert.equal(typeof tabId, "number");
  const step = (name, extra = {}) => ui({ type: "kyverify:ui:kydrive", tabId, step: name, ...extra });

  // 1. A new account.
  kd.state.stepUp = false;
  assert.deepEqual(await step("start"), { ok: false, error: "step-up", method: "password" }, `KyDrive saw: ${kd.state.log.join(", ")} refused ${kd.state.refused}`);
  kd.state.stepUp = true;
  const started = await step("start");
  assert.deepEqual(started, { ok: true, origin: ORIGIN, account: USER, name: "alice", existing: false }, `KyDrive refused: ${kd.state.refused}`);
  const made = await step("create");
  assert.equal(made?.ok, true, JSON.stringify(made));
  assert.match(made.fingerprint, /^[0-9a-f]{64}$/);
  assert.match(kd.state.enrolled?.recipient ?? "", /^age1/);
  assert.ok(kd.state.recovery);
  assert.deepEqual(kd.state.refused, [], `KyDrive refused: ${kd.state.refused.join(", ")}`);
  console.log("Firefox: linked a new KyDrive account; the content script's requests carried KyDrive's origin and KyDrive verified every signature.");

  // 2. The page saw nothing; the store holds the only copy.
  assert.deepEqual(await inPage("arguments[0](window.__FETCHES)"), []);
  const records = await inExt(async () => {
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
      const text = r.locked ? null : new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: r.iv, additionalData: aad }, device, r.ct));
      out.push({ kind: r.kind, origin: r.origin, account: r.account, locked: r.locked, text });
    }
    db.close();
    return out;
  });
  assert.equal(records.length, 1);
  assert.deepEqual([records[0].kind, records[0].origin, records[0].account], ["kydrive", ORIGIN, USER]);
  const secret = JSON.parse(records[0].text);
  const seen = JSON.stringify([started, made]);
  assert.equal(seen.includes(secret.p) || seen.includes(secret.s.slice(0, 40)) || seen.includes(kd.state.token), false);
  console.log("Firefox: no reply carries the stored secret or the device token; the page's JavaScript saw no request.");

  // 3. The page-held device.
  const pd = await step("page-devices", { account: USER });
  assert.deepEqual(pd, { ok: true, pageKey: true, devices: [{ id: "d-page", name: "Web browser", created: "2026-12-01T10:00:00Z" }] });
  assert.deepEqual(await step("remove-page-device", { account: USER, id: "d-page" }), { ok: true });
  assert.deepEqual(kd.state.revoked, ["d-page"]);
  assert.equal(await inPage(`arguments[0](localStorage.getItem("kydrive-vault-key:${USER}"))`), null);
  console.log("Firefox: removed the page-held device and the page's key.");

  // 4. Locked, then the recovery key on a second link.
  assert.deepEqual(await ui({ type: "kyverify:ui:keys-set-passphrase", passphrase: PASS }), { ok: true });
  assert.deepEqual(await ui({ type: "kyverify:ui:keys-lock" }), { ok: true });
  assert.equal((await step("start"))?.existing, true);
  assert.deepEqual(await step("restore", { recovery: made.recovery }), { ok: false, error: "locked" });
  assert.deepEqual(await ui({ type: "kyverify:ui:keys-unlock", passphrase: PASS }), { ok: true });
  const restored = await step("restore", { recovery: made.recovery });
  assert.deepEqual(restored, { ok: true, fingerprint: made.fingerprint });
  assert.deepEqual(kd.state.refused, []);
  console.log("Firefox: a locked store answered locked, then after unlock the recovery key opened the account.");

  // 5. Only the background drives the relay.
  const forged = await inExt(
    ({ t, o }) => browser.tabs.sendMessage(t, { type: "kyverify:bg:fetch", origin: o, method: "GET", path: "/api/devices", headers: {}, session: true }, { frameId: 0 }),
    { t: tabId, o: ORIGIN },
  );
  assert.deepEqual(forged, { ok: false });
  // From the background page: the page's origin is served (control); another is refused, unsent.
  const fromBg = (o) => inExt(
    async ({ t, o }) => (await browser.runtime.getBackgroundPage()).browser.tabs.sendMessage(t, { type: "kyverify:bg:fetch", origin: o, method: "GET", path: "/api/devices", headers: {}, session: true }, { frameId: 0 }),
    { t: tabId, o },
  );
  assert.equal((await fromBg(ORIGIN))?.status, 200, "control: the background's own request is served");
  const sent = kd.state.log.length;
  assert.deepEqual(await fromBg(OTHER), { ok: false });
  assert.equal(kd.state.log.length, sent, "the refused request reached no server");
  console.log("Firefox: an extension page's relay request is refused; the background's is pinned to the page's origin.");
  console.log("Firefox KyDrive link gate PASSED.");
} finally {
  if (session !== null) await wd("DELETE", `/session/${session}`).catch(() => {});
  driver.kill();
  server.close();
  rmSync(workDir, { recursive: true, force: true });
}

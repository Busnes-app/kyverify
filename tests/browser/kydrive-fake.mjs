/**
 * Shared by the Chromium and Firefox KyDrive link gates: a verified self-hosted KyDrive page
 * signed with TEST-ONLY keys (tests/fixtures/test-keys.ts), the test background that trusts
 * them, and a fake KyDrive API that enforces what kydrive-server does for a vault browser:
 * - the approval needs the session cookie, its CSRF token and a same-origin request;
 * - the token exchange needs Origin to be KyDrive's own origin and the PKCE verifier;
 * - a vault request needs KyDrive's origin rule (kydrive internal/api/vault.go vaultBrowser),
 *   no cookie, and a P-256 signature over KyDrive's message (devicesig.go), checked here with
 *   node:crypto, with a fresh nonce.
 */

import { createHash, createPublicKey, verify } from "node:crypto";
import { writeFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL, URLSearchParams } from "node:url";
import * as esbuild from "esbuild";

export const USER = "0b6f2a6e-3c4d-4e5f-8a9b-0c1d2e3f4a5b";
export const ORG = "5c0e7a2b-1d3f-4b6a-9c8d-7e6f5a4b3c2d";
export const CSRF = "csrf-token-0123456789";

/**
 * The page's own script: it records every fetch the page's JavaScript world makes, and holds
 * a page-held vault key, as KyDrive's web app does without KyVerify.
 */
export const PAGE_SCRIPT = [
  "window.__FETCHES = [];",
  "const realFetch = window.fetch.bind(window);",
  "window.fetch = (input, init) => { window.__FETCHES.push(String(input)); return realFetch(input, init); };",
  `localStorage.setItem('kydrive-vault-key:${USER}', 'page-held-sealed-key');`,
  "window.__READY_STATUS = null;",
  "const nonce = 'kydrivelinknonce0123456789';",
  "window.addEventListener('message', (e) => {",
  "  if (e.source === window && e.data && e.data.type === 'kyverify:ready' && e.data.nonce === nonce) window.__READY_STATUS = e.data.status;",
  "});",
  "const hello = () => { if (window.__READY_STATUS === null) window.postMessage({ type: 'kyverify:hello', protocolVersion: 1, nonce }, location.origin); };",
  "hello();",
  "setInterval(hello, 100);",
].join("\n") + "\n";

export async function pageHtml() {
  const sri = `sha384-${createHash("sha384").update(PAGE_SCRIPT).digest("base64")}`;
  return `<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><title>KyDrive</title></head>
  <body>
    <script src="/assets/index-3f9a.js" integrity="${sri}" crossorigin="anonymous"></script>
  </body>
</html>`;
}

/** The signed release envelope for the page, and the test trust anchors, serialised. */
export async function buildFixture(ROOT, workDir) {
  const code = `
    import { makeTestManifest, makeTestTrustFixture, signTestReleaseEnvelope } from "./tests/fixtures/test-keys.ts";
    import { utf8ToBytes } from "./src/core/bytes.ts";
    export async function build(htmlText, scriptText) {
      const fx = await makeTestTrustFixture();
      const manifest = await makeTestManifest({
        app: "kydrive-web", channel: "stable", version: "2026.12.1", sequence: 42, min_sequence: 39,
        htmlBytes: utf8ToBytes(htmlText), scriptBytes: utf8ToBytes(scriptText),
      });
      const envelope = await signTestReleaseEnvelope({ manifest, signers: [fx.releaseKey1], logKey: fx.logKey, witnesses: [fx.witness1, fx.witness2] });
      const a = fx.trustAnchors1of1;
      return { envelope, anchors: {
        releasePublicKeysBase64: [...a.releasePublicKeysBase64],
        releaseSignatureThreshold: a.releaseSignatureThreshold,
        isOfficialKyTrustAnchor: a.isOfficialKyTrustAnchor,
        logPublicKeys: [...a.sigsum.logPublicKeys.entries()].map(([k, v]) => [k, Array.from(v)]),
        witnessPublicKeys: [...a.sigsum.witnessPublicKeys.entries()].map(([k, v]) => [k, Array.from(v)]),
        witnessThreshold: a.sigsum.witnessThreshold,
        builtinFloors: a.builtinFloors,
      } };
    }`;
  const built = await esbuild.build({ stdin: { contents: code, resolveDir: ROOT, loader: "ts" }, bundle: true, format: "esm", platform: "node", write: false });
  const helper = path.join(workDir, "kydrive-fixture.mjs");
  writeFileSync(helper, built.outputFiles[0].text);
  const mod = await import(pathToFileURL(helper).href);
  return mod.build(await pageHtml(), PAGE_SCRIPT);
}

/** The TEST-ONLY background: the shipped controller, trusting the test keys. */
export async function buildTestBackground(ROOT, anchors, feedOrigin, target) {
  const src = `
    import { getExtensionApi } from "./src/background/api.ts";
    import { KyVerifyController } from "./src/background/controller.ts";
    const s = ${JSON.stringify(anchors)};
    const trustAnchors = {
      releasePublicKeysBase64: s.releasePublicKeysBase64,
      releaseSignatureThreshold: s.releaseSignatureThreshold,
      isOfficialKyTrustAnchor: s.isOfficialKyTrustAnchor,
      sigsum: {
        logPublicKeys: new Map(s.logPublicKeys.map(([k, a]) => [k, new Uint8Array(a)])),
        witnessPublicKeys: new Map(s.witnessPublicKeys.map(([k, a]) => [k, new Uint8Array(a)])),
        witnessThreshold: s.witnessThreshold,
      },
      builtinFloors: s.builtinFloors,
    };
    const controller = new KyVerifyController(getExtensionApi(), { trustAnchors, feedBaseUrl: ${JSON.stringify(`${feedOrigin}/no-feed`)} });
    controller.registerListeners();
    void controller.init();`;
  const out = await esbuild.build({ stdin: { contents: src, resolveDir: ROOT, loader: "ts" }, bundle: true, format: "esm", platform: "browser", target: [target], write: false });
  return out.outputFiles[0].text;
}

const sha256hex = (b) => createHash("sha256").update(b).digest("hex");
const b64url = (b) => Buffer.from(b).toString("base64url");

/** A fake KyDrive at `origin`. `handle` returns false for anything it doesn't serve. */
export function fakeKyDrive(origin, envelope, html) {
  const state = {
    stepUp: true,
    challenge: "",
    spki: null,
    token: `kyd_${"T".repeat(43)}`,
    enrolled: null,
    recovery: null,
    nonces: new Set(),
    revoked: [],
    log: [],
    refused: [],
  };
  const refuse = (res, why, status = 403) => {
    state.refused.push(why);
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: why }));
    return true;
  };
  const json = (res, status, v) => {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(v));
    return true;
  };
  const cookies = (req) => Object.fromEntries((req.headers.cookie ?? "").split(";").map((c) => c.trim().split("=")).filter((p) => p.length === 2));

  /** kydrive vault.go vaultBrowser + devicesig.go verifyDeviceRequest. */
  function deviceOk(req, body) {
    const o = req.headers.origin;
    const browser = o === origin || (o === undefined && req.headers["sec-fetch-site"] === "same-origin");
    if (!browser) return "origin";
    if (req.headers.cookie !== undefined) return "cookie";
    if (req.headers.authorization !== `Bearer ${state.token}` || state.spki === null) return "token";
    const date = req.headers["kydrive-date"];
    const nonce = req.headers["kydrive-nonce"];
    const digest = req.headers["kydrive-content-sha256"];
    if (Math.abs(Date.now() - Number(date)) > 5 * 60_000 || state.nonces.has(nonce)) return "replay";
    if (digest !== sha256hex(body)) return "body";
    const msg = ["kydrive-request-v1", origin, req.method, req.url, date, nonce, sha256hex(""), digest].join("|");
    const key = createPublicKey({ key: Buffer.from(state.spki, "base64"), format: "der", type: "spki" });
    if (!verify("sha256", Buffer.from(msg), key, Buffer.from(req.headers["kydrive-signature"] ?? "", "base64"))) return "signature";
    state.nonces.add(nonce);
    return null;
  }

  function handle(req, res, body) {
    const url = req.url ?? "";
    if (url === "/.well-known/kyverify/kydrive-web.json") return json(res, 200, envelope);
    if (url === "/assets/index-3f9a.js") {
      res.writeHead(200, { "Content-Type": "text/javascript; charset=utf-8" });
      res.end(PAGE_SCRIPT);
      return true;
    }
    if (url === "/") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Set-Cookie": ["kd_session=s1; Path=/; Secure; HttpOnly; SameSite=Lax", `ky_csrf=${CSRF}; Path=/; Secure; SameSite=Lax`],
      });
      res.end(html);
      return true;
    }
    if (!url.startsWith("/api/")) return false;
    const key = `${req.method} ${url}`;
    state.log.push(key);
    const session = cookies(req)["kd_session"] === "s1";
    const csrfOk = req.headers["x-csrf-token"] === CSRF && req.headers.origin === origin && req.headers["sec-fetch-site"] === "same-origin";

    if (key === "POST /api/devices/approve") {
      if (!session) return refuse(res, "approve-session", 401);
      if (!csrfOk) return refuse(res, "approve-csrf");
      if (!state.stepUp) return json(res, 403, { error: "Confirm it's you to continue", code: "step_up_required", method: "password" });
      const b = JSON.parse(body.toString());
      if (b.platform !== "vault-browser" || b.redirect !== `${origin}/`) return refuse(res, "approve-body", 400);
      state.challenge = b.challenge;
      state.deviceName = b.name;
      return json(res, 200, { redirect: `${b.redirect}?code=one-time-code&state=${encodeURIComponent(b.state)}` });
    }
    if (key === "POST /api/vault-browser/token") {
      if (req.headers.origin !== origin) return refuse(res, "token-origin");
      if (req.headers.cookie !== undefined) return refuse(res, "token-cookie");
      const f = new URLSearchParams(body.toString());
      if (f.get("code") !== "one-time-code" || b64url(createHash("sha256").update(f.get("verifier") ?? "").digest()) !== state.challenge) {
        return refuse(res, "token-pkce", 400);
      }
      state.challenge = "";
      state.spki = f.get("publicKey");
      return json(res, 200, { token: state.token, user_id: USER, org_id: ORG, user: "alice", devices_url: `${origin}/` });
    }
    if (key === "GET /api/devices") {
      if (!session) return refuse(res, "devices-session", 401);
      return json(res, 200, [
        { id: "d-page", name: "Web browser", platform: "vault-browser", created: "2026-12-01T10:00:00Z", last_used: 0 },
        { id: "d-laptop", name: "Laptop", platform: "linux", created: "2026-11-01T10:00:00Z", last_used: 0 },
      ]);
    }
    if (key === "DELETE /api/devices/d-page?wipe=false") {
      if (!session || !csrfOk) return refuse(res, "revoke-csrf");
      state.revoked.push("d-page");
      return json(res, 200, { wipe: false });
    }
    const why = deviceOk(req, body);
    if (why !== null) return refuse(res, `device-${why}`, 401);
    if (key === `GET /api/vault-keys/${USER}`) return state.enrolled === null ? json(res, 404, { error: "not found" }) : json(res, 200, state.enrolled);
    if (key === "PUT /api/vault-keys") {
      state.enrolled = JSON.parse(body.toString());
      return json(res, 200, state.enrolled);
    }
    if (key === "POST /api/vault-recovery") {
      state.recovery = JSON.parse(body.toString());
      return json(res, 200, {});
    }
    if (key === "GET /api/vault-recovery") return state.recovery === null ? json(res, 404, {}) : json(res, 200, state.recovery);
    return json(res, 404, { error: "not found" });
  }
  return { state, handle };
}

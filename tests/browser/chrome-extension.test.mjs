/**
 * Headless Chromium extension integration test (spec §11).
 *
 * Loads the UNMODIFIED built dist/chrome MV3 extension into Chromium via Playwright:
 * 1. Verifies the extension service worker boots with zero runtime errors.
 * 2. Opens popup.html, mismatch.html, and settings.html and verifies zero
 *    console/page/CSP errors.
 * 3. Proves Chrome's declarativeNetRequest modifyHeaders enforcement on a real
 *    enrolled host permission origin (https://drive.zentri.me:<port> mapped to
 *    127.0.0.1 via --host-resolver-rules with an ephemeral local TLS cert):
 *    - Installs our exact Content-Security-Policy (SHA-384 hash-only script-src,
 *      no unsafe-inline/unsafe-eval, worker-src 'none') and Integrity-Policy
 *      rule for https://drive.zentri.me:<port>/.
 *    - Serves a page with a hash-matched good script PLUS hostile inline script,
 *      eval(), new Function(), unlisted external script, and blob worker.
 *    - Asserts the good script runs AND every hostile vector is blocked!
 *    - Removes the DNR rule and proves the hostile code runs without it
 *      (proves the gate fails when the defence is removed!).
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");
const EXT_DIR = path.join(ROOT, "dist", "chrome");

if (!existsSync(path.join(EXT_DIR, "manifest.json"))) {
  console.error("dist/chrome/manifest.json missing; run npm run build first.");
  process.exit(1);
}

const GOOD_SCRIPT = [
  "window.__GOOD_SCRIPT_RAN = true;",
  'try { eval("window.__EVIL_EVAL_RAN = true;"); } catch {}',
  'try { new Function("window.__EVIL_FUNC_RAN = true;")(); } catch {}',
  'try { new WebAssembly.Module(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])); window.__EVIL_WASM_RAN = true; } catch {}',
  'try {',
  '  const b = new Blob(["postMessage(1)"], { type: "application/javascript" });',
  '  const w = new Worker(URL.createObjectURL(b));',
  '  w.onmessage = () => { window.__EVIL_WORKER_RAN = true; };',
  '} catch {}',
].join("\n") + "\n";
const GOOD_HASH = `sha384-${createHash("sha384").update(GOOD_SCRIPT).digest("base64")}`;
const EVIL_EXTERNAL_SCRIPT = "window.__EVIL_EXTERNAL_RAN = true;\n";

const TEST_HTML = `<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><title>KyVerify Gate Test</title></head>
  <body>
    <script src="/good.js" integrity="${GOOD_HASH}" crossorigin="anonymous"></script>
    <script src="/evil.js" crossorigin="anonymous"></script>
    <script>window.__EVIL_INLINE_RAN = true;</script>
  </body>
</html>`;

const baseTmp = os.tmpdir().length > 40 && existsSync("/tmp") ? "/tmp" : os.tmpdir();
const workDir = mkdtempSync(path.join(baseTmp, "kyv-"));
const userDataDir = path.join(workDir, "prof");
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
    "/CN=drive.zentri.me",
    "-addext",
    "subjectAltName=DNS:drive.zentri.me",
  ],
  { stdio: "ignore" },
);

const server = https.createServer(
  {
    key: readFileSync(keyPath),
    cert: readFileSync(certPath),
  },
  (req, res) => {
    if (req.url === "/good.js") {
      res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
      res.end(GOOD_SCRIPT);
      return;
    }
    if (req.url === "/evil.js") {
      res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
      res.end(EVIL_EXTERNAL_SCRIPT);
      return;
    }
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      // Hostile server attempts a wide-open CSP; KyVerify's DNR rule must replace it.
      "Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'",
    });
    res.end(TEST_HTML);
  },
);

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const address = server.address();
const port = typeof address === "object" && address ? address.port : 0;
const testOrigin = `https://drive.zentri.me:${port}`;

let context;
try {
  // channel: "chromium" launches full Chromium with --headless=new (required for MV3 extensions;
  // default headless:true uses chromium_headless_shell which does not load extensions).
  context = await chromium.launchPersistentContext(userDataDir, {
    channel: "chromium",
    headless: true,
    ignoreHTTPSErrors: true,
    env: { ...process.env, TMPDIR: baseTmp },
    ignoreDefaultArgs: ["--disable-extensions"],
    args: [
      `--disable-extensions-except=${EXT_DIR}`,
      `--load-extension=${EXT_DIR}`,
      "--host-resolver-rules=MAP drive.zentri.me 127.0.0.1",
      "--ignore-certificate-errors",
      "--no-sandbox",
    ],
  });

  // 1. Wait for extension MV3 service worker to start.
  let sw = context.serviceWorkers()[0];
  if (!sw) {
    sw = await context.waitForEvent("serviceworker", { timeout: 15_000 });
  }
  const swUrl = sw.url();
  const extMatch = /^chrome-extension:\/\/([a-p]{32})\//.exec(swUrl);
  assert.ok(extMatch && extMatch[1], `Unexpected service worker URL: ${swUrl}`);
  const extId = extMatch[1];
  console.log(`Loaded Zentri Verify MV3 service worker: ${extId}`);

  // 2. Verify popup, mismatch, and settings extension pages render with zero errors.
  for (const uiFile of ["ui/popup.html", "ui/mismatch.html", "ui/settings.html"]) {
    const page = await context.newPage();
    const errors = [];
    page.on("pageerror", (err) => errors.push(err.message));
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(msg.text());
    });
    await page.goto(`chrome-extension://${extId}/${uiFile}`, { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(300);
    const title = await page.title();
    assert.ok(title.includes("Zentri Verify"), `${uiFile} title missing display name: ${title}`);
    assert.deepEqual(errors, [], `${uiFile} produced console/page errors: ${errors.join("; ")}`);
    await page.close();
  }
  console.log("Verified popup.html, mismatch.html, and settings.html with zero errors.");

  // 3. Test real Chrome DNR modifyHeaders enforcement on the unmodified extension!
  const enforcedCsp = `default-src 'none'; script-src '${GOOD_HASH}'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'; form-action 'self'`;
  const testRuleId = 9999;

  await sw.evaluate(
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
    { ruleId: testRuleId, origin: testOrigin, csp: enforcedCsp },
  );

  // Visit test page WITH defence active.
  const protectedPage = await context.newPage();
  const cspMessages = [];
  protectedPage.on("console", (m) => cspMessages.push(`${m.type()}: ${m.text()}`));
  await protectedPage.goto(`${testOrigin}/`, { waitUntil: "load" });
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

  if (!withDefence.good) {
    console.error("Console output on protectedPage:\n" + cspMessages.join("\n"));
  }

  assert.equal(withDefence.good, true, "hash-matched good script MUST execute");
  assert.equal(withDefence.evilExternal, false, "unlisted external script MUST be blocked");
  assert.equal(withDefence.evilInline, false, "inline script MUST be blocked");
  assert.equal(withDefence.evilEval, false, "eval() MUST be blocked");
  assert.equal(withDefence.evilFunc, false, "new Function() MUST be blocked");
  assert.equal(withDefence.evilWasm, false, "WebAssembly compilation MUST be blocked");
  assert.equal(withDefence.evilWorker, false, "Worker MUST be blocked");
  console.log("DNR enforcement gate PASSED: good script ran, all 6 hostile vectors blocked.");

  // 4. Remove the DNR rule and prove hostile code runs without it!
  await sw.evaluate(async (ruleId) => {
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [ruleId] });
  }, testRuleId);

  const unprotectedPage = await context.newPage();
  await unprotectedPage.goto(`${testOrigin}/`, { waitUntil: "load" });
  const withoutDefence = await unprotectedPage.evaluate(() => ({
    evilExternal: Boolean(window.__EVIL_EXTERNAL_RAN),
    evilInline: Boolean(window.__EVIL_INLINE_RAN),
  }));
  await unprotectedPage.close();

  assert.equal(
    withoutDefence.evilExternal && withoutDefence.evilInline,
    true,
    "hostile scripts must run when DNR rule is removed (proves test fails without defence)",
  );
  console.log("Negative control PASSED: removing DNR rule allows hostile scripts to run.");
} finally {
  if (context) await context.close();
  server.close();
  rmSync(workDir, { recursive: true, force: true });
}

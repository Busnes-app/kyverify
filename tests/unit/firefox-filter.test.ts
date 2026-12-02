import assert from "node:assert/strict";
import test from "node:test";
import { buildDnrRulesForOrigins } from "../../src/background/dnr.js";
import { replaceSecurityHeaders } from "../../src/background/firefox-filter.js";
import { resolveEnrolledOrigins } from "../../src/config/origins.js";
import { utf8ToBytes } from "../../src/core/bytes.js";
import {
  INTEGRITY_POLICY_HEADER_NAME,
  INTEGRITY_POLICY_HEADER_VALUE,
  LOCKDOWN_CSP,
} from "../../src/core/csp.js";
import {
  classifyResourceType,
  verifyFirefoxResponseBody,
} from "../../src/core/firefox-verifier.js";
import { makeTestManifest } from "../fixtures/test-keys.js";

test("Firefox response verifier allows exact SHA-384 matches and stubs tampered or unlisted responses", async () => {
  const goodScript = utf8ToBytes('console.info("ok");\n');
  const goodHtml = utf8ToBytes("<!doctype html><html><body>ok</body></html>");
  const goodCss = utf8ToBytes("body{margin:0}\n");

  const manifest = await makeTestManifest({
    scriptBytes: goodScript,
    htmlBytes: goodHtml,
    cssBytes: goodCss,
  });

  // 1. Exact HTML match (including / -> /index.html mapping).
  const okHtml = await verifyFirefoxResponseBody({
    resourceType: "main_frame",
    rawUrl: "https://drive.krotri.app/",
    bodyBytes: goodHtml,
    acceptedManifests: [manifest],
  });
  assert.equal(okHtml.allow, true);

  // 2. Exact JS and CSS match.
  const okJs = await verifyFirefoxResponseBody({
    resourceType: "script",
    rawUrl: "https://drive.krotri.app/assets/index-3f9a.js?v=1",
    bodyBytes: goodScript,
    acceptedManifests: [manifest],
  });
  assert.equal(okJs.allow, true);

  const okCss = await verifyFirefoxResponseBody({
    resourceType: "stylesheet",
    rawUrl: "https://drive.krotri.app/assets/index-77d0.css",
    bodyBytes: goodCss,
    acceptedManifests: [manifest],
  });
  assert.equal(okCss.allow, true);

  // 3. Tampered script bytes -> hash-mismatch + stub.
  const badJs = await verifyFirefoxResponseBody({
    resourceType: "script",
    rawUrl: "https://drive.krotri.app/assets/index-3f9a.js",
    bodyBytes: utf8ToBytes("stealKeys();"),
    acceptedManifests: [manifest],
  });
  assert.equal(badJs.allow, false);
  if (!badJs.allow) {
    assert.equal(badJs.kind, "hash-mismatch");
    assert.ok(badJs.expectedHash && badJs.observedHash);
    assert.notEqual(badJs.expectedHash, badJs.observedHash);
    assert.ok(badJs.stubBytes.byteLength > 0);
  }

  // 4. Tampered HTML document -> hash-mismatch + blocked HTML stub.
  const badHtml = await verifyFirefoxResponseBody({
    resourceType: "main_frame",
    rawUrl: "https://drive.krotri.app/index.html",
    bodyBytes: utf8ToBytes("<html><body>phishing</body></html>"),
    acceptedManifests: [manifest],
  });
  assert.equal(badHtml.allow, false);
  if (!badHtml.allow) {
    assert.equal(badHtml.kind, "hash-mismatch");
  }

  // 5. Unlisted script path -> unlisted-path + stub.
  const unlisted = await verifyFirefoxResponseBody({
    resourceType: "script",
    rawUrl: "https://drive.krotri.app/assets/injected.js",
    bodyBytes: goodScript,
    acceptedManifests: [manifest],
  });
  assert.equal(unlisted.allow, false);
  if (!unlisted.allow) {
    assert.equal(unlisted.kind, "unlisted-path");
  }

  // 6. Workers and wasm are classified & handled strictly.
  assert.equal(classifyResourceType("xmlhttprequest", "https://drive.krotri.app/a.wasm"), "wasm");
  assert.equal(classifyResourceType("worker", "https://drive.krotri.app/sw.js"), "worker");

  const blockedWorker = await verifyFirefoxResponseBody({
    resourceType: "worker",
    rawUrl: "https://drive.krotri.app/sw.js",
    bodyBytes: goodScript,
    acceptedManifests: [manifest],
  });
  assert.equal(blockedWorker.allow, false);

  // 7. No verified manifest -> fail closed (missing-manifest).
  const noManifest = await verifyFirefoxResponseBody({
    resourceType: "main_frame",
    rawUrl: "https://drive.krotri.app/",
    bodyBytes: goodHtml,
    acceptedManifests: [],
  });
  assert.equal(noManifest.allow, false);
  if (!noManifest.allow) {
    assert.equal(noManifest.kind, "missing-manifest");
  }
});

test("header replacement and DNR rules replace server CSP and fail closed to LOCKDOWN_CSP", () => {
  const replaced = replaceSecurityHeaders(
    [
      { name: "Content-Type", value: "text/html" },
      { name: "content-security-policy", value: "script-src 'unsafe-inline' *" },
    ],
    LOCKDOWN_CSP,
  );
  const cspHeaders = replaced.filter((h) => h.name.toLowerCase() === "content-security-policy");
  assert.equal(cspHeaders.length, 1);
  assert.equal(cspHeaders[0]?.value, LOCKDOWN_CSP);
  const integrityHeaders = replaced.filter(
    (h) => h.name.toLowerCase() === INTEGRITY_POLICY_HEADER_NAME.toLowerCase(),
  );
  assert.equal(integrityHeaders[0]?.value, INTEGRITY_POLICY_HEADER_VALUE);

  const enrolled = resolveEnrolledOrigins([], []);
  const rules = buildDnrRulesForOrigins({
    enrolledOrigins: enrolled,
    verifiedByOrigin: new Map(),
  });
  assert.equal(rules.length, enrolled.size);
  for (const rule of rules) {
    const cspOp = rule.action.responseHeaders.find((op) => op.header === "Content-Security-Policy");
    assert.equal(cspOp?.operation, "set");
    assert.equal(cspOp?.value, LOCKDOWN_CSP);
    const ipOp = rule.action.responseHeaders.find((op) => op.header === INTEGRITY_POLICY_HEADER_NAME);
    assert.equal(ipOp?.operation, "set");
    assert.equal(ipOp?.value, INTEGRITY_POLICY_HEADER_VALUE);
  }
});

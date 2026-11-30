import assert from "node:assert/strict";
import test from "node:test";
import { sriSha384, utf8ToBytes } from "../../src/core/bytes.js";
import { buildEnforcedCsp, LOCKDOWN_CSP, validateManifestCsp } from "../../src/core/csp.js";

test("validateManifestCsp accepts strict spec-compliant CSP and normalizes defaults", async () => {
  const h1 = await sriSha384(utf8ToBytes("console.log(1);"));
  const h2 = await sriSha384(utf8ToBytes("console.log(2);"));
  const files = {
    "/assets/app.js": h1,
    "/assets/vendor.mjs": h2,
    "/assets/app.css": await sriSha384(utf8ToBytes("body{}")),
  };
  const csp = `default-src 'none'; script-src '${h1}' '${h2}'; style-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'`;
  const res = validateManifestCsp(csp, files);
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.deepEqual(res.scriptHashes, [h1, h2]);
    assert.ok(res.normalizedCsp.includes("form-action 'self'"));
    assert.ok(res.normalizedCsp.includes("script-src-attr 'none'"));
  }
});

test("validateManifestCsp refuses every looser CSP bypass", async () => {
  const h1 = await sriSha384(utf8ToBytes("console.log(1);"));
  const hUnlisted = await sriSha384(utf8ToBytes("evil();"));
  const files = { "/assets/app.js": h1 };

  const badPolicies: readonly [string, string][] = [
    [
      "unsafe-inline in script-src",
      `default-src 'none'; script-src '${h1}' 'unsafe-inline'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'`,
    ],
    [
      "unsafe-eval",
      `default-src 'none'; script-src '${h1}' 'unsafe-eval'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'`,
    ],
    [
      "wasm-unsafe-eval",
      `default-src 'none'; script-src '${h1}' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'`,
    ],
    [
      "host source in script-src",
      `default-src 'none'; script-src '${h1}' https://cdn.evil.test; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'`,
    ],
    [
      "'self' in script-src",
      `default-src 'none'; script-src 'self' '${h1}'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'`,
    ],
    [
      "strict-dynamic in script-src",
      `default-src 'none'; script-src '${h1}' 'strict-dynamic'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'`,
    ],
    [
      "worker-src not 'none'",
      `default-src 'none'; script-src '${h1}'; object-src 'none'; base-uri 'none'; worker-src 'self'; frame-ancestors 'self'`,
    ],
    [
      "object-src not 'none'",
      `default-src 'none'; script-src '${h1}'; object-src 'self'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'`,
    ],
    [
      "base-uri not 'none'",
      `default-src 'none'; script-src '${h1}'; object-src 'none'; base-uri 'self'; worker-src 'none'; frame-ancestors 'self'`,
    ],
    [
      "frame-ancestors wildcard",
      `default-src 'none'; script-src '${h1}'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors https:`,
    ],
    [
      "external form-action",
      `default-src 'none'; script-src '${h1}'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'; form-action https://evil.test`,
    ],
    [
      "hash in script-src not present in manifest files",
      `default-src 'none'; script-src '${h1}' '${hUnlisted}'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'`,
    ],
    [
      "manifest script missing from script-src",
      `default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'`,
    ],
    [
      "header CRLF injection",
      `default-src 'none';\r\nX-Injected: 1; script-src '${h1}'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'`,
    ],
  ];

  for (const [label, policy] of badPolicies) {
    const res = validateManifestCsp(policy, files);
    assert.equal(res.ok, false, `CSP should have been refused: ${label}`);
  }
});

test("buildEnforcedCsp returns LOCKDOWN_CSP when empty and unions verified hashes across releases", async () => {
  assert.equal(buildEnforcedCsp([]), LOCKDOWN_CSP);
  const h1 = await sriSha384(utf8ToBytes("v1"));
  const h2 = await sriSha384(utf8ToBytes("v2"));
  const combined = buildEnforcedCsp([
    {
      normalizedCsp: `default-src 'none'; script-src '${h2}'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'; form-action 'self'`,
      scriptHashes: [h2],
    },
    {
      normalizedCsp: `default-src 'none'; script-src '${h1}'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'; form-action 'self'`,
      scriptHashes: [h1],
    },
  ]);
  assert.ok(combined.includes(`'${h1}'`));
  assert.ok(combined.includes(`'${h2}'`));
});

test("validateManifestCsp accepts recognized valueless directives while rejecting empty source-list directives", async () => {
  const h1 = await sriSha384(utf8ToBytes("console.log(1);"));
  const files = { "/assets/app.js": h1 };

  const validWithValueless = `default-src 'none'; script-src '${h1}'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'; upgrade-insecure-requests; block-all-mixed-content; sandbox`;
  const okRes = validateManifestCsp(validWithValueless, files);
  assert.equal(okRes.ok, true);
  if (okRes.ok) {
    assert.ok(okRes.normalizedCsp.includes("upgrade-insecure-requests;"));
    assert.ok(okRes.normalizedCsp.includes("block-all-mixed-content;"));
    assert.ok(okRes.normalizedCsp.includes("sandbox;"));
    assert.equal(okRes.normalizedCsp.includes("upgrade-insecure-requests ;"), false);
  }

  const invalidEmptySourceList = `default-src 'none'; script-src '${h1}'; img-src; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'`;
  const badRes = validateManifestCsp(invalidEmptySourceList, files);
  assert.equal(badRes.ok, false);
});

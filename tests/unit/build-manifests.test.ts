import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { compareStoreZipBuffers } from "../../scripts/compare-store-package.mjs";
import { createDeterministicZip, readZipEntries } from "../../scripts/zip.mjs";

const ROOT = path.resolve(process.cwd());

test("built Chrome, Edge, and Firefox manifests satisfy all spec security constraints", () => {
  const distDir = path.join(ROOT, "dist");
  assert.equal(existsSync(distDir), true, "run npm run build before npm test");

  for (const target of ["chrome", "edge", "firefox"] as const) {
    const manifestPath = path.join(distDir, target, "manifest.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as Record<string, unknown>;

    // Display name is "Zentri Verify" everywhere.
    assert.equal(manifest["name"], "Zentri Verify");
    assert.equal(manifest["manifest_version"], 3);

    // Zero web_accessible_resources and zero externally_connectable (spec §4, §9).
    assert.equal("web_accessible_resources" in manifest, false);
    assert.equal("externally_connectable" in manifest, false);

    // Strict extension CSP: no unsafe-inline, no unsafe-eval, no remote scripts.
    const csp = (manifest["content_security_policy"] as { extension_pages?: string } | undefined)
      ?.extension_pages;
    assert.ok(csp, `${target}: extension_pages CSP required`);
    assert.equal(csp.includes("unsafe-inline"), false);
    assert.equal(csp.includes("unsafe-eval"), false);
    assert.equal(csp.includes("wasm-unsafe-eval"), false);
    assert.ok(csp.includes("script-src 'self'"));

    // No <all_urls> or wildcard host in required host_permissions.
    const hosts = (manifest["host_permissions"] as string[] | undefined) ?? [];
    assert.equal(hosts.includes("<all_urls>"), false);
    assert.equal(hosts.includes("https://*/*"), false);
    assert.deepEqual(hosts, [
      "https://drive.zentri.me/*",
      "https://mail.zentri.me/*",
      "https://messages.zentri.me/*",
      "https://notes.zentri.me/*",
      "https://raw.githubusercontent.com/Busnes-app/kyverify-releases/*",
      "https://reports.zentri.me/*",
    ]);

    // Optional host permissions allow narrow per-origin runtime HTTPS grants on Chrome, Edge, and Firefox 128+ MV3,
    // without requesting <all_urls>.
    const optionalHosts = (manifest["optional_host_permissions"] as string[] | undefined) ?? [];
    assert.deepEqual(optionalHosts, ["https://*/*"]);
    assert.equal(optionalHosts.includes("<all_urls>"), false);

    if (target === "firefox") {
      // Owner Q7: NEVER Firefox for Android.
      const bss = manifest["browser_specific_settings"] as Record<string, unknown> | undefined;
      assert.ok(bss?.["gecko"]);
      assert.equal("gecko_android" in (bss ?? {}), false);
      const perms = (manifest["permissions"] as string[] | undefined) ?? [];
      assert.ok(perms.includes("webRequestBlocking"));
      assert.ok(perms.includes("webRequestFilterResponse"));
    } else {
      const storage = manifest["storage"] as { managed_schema?: string } | undefined;
      assert.equal(storage?.managed_schema, "managed_schema.json");
      assert.equal(existsSync(path.join(distDir, target, "managed_schema.json")), true);
    }

    // Check bundled background & bridge scripts contain no eval() or new Function().
    for (const scriptRel of ["background.js", "content/bridge.js", "ui/popup.js", "ui/mismatch.js", "ui/settings.js"]) {
      const code = readFileSync(path.join(distDir, target, scriptRel), "utf8");
      assert.equal(/\beval\s*\(/.test(code), false, `${target}/${scriptRel} must not call eval`);
      assert.equal(/\bnew\s+Function\s*\(/.test(code), false, `${target}/${scriptRel} must not call new Function`);
    }

    // Content script must NEVER request permissions or trigger enrolment.
    const bridgeCode = readFileSync(path.join(distDir, target, "content/bridge.js"), "utf8");
    assert.equal(bridgeCode.includes("permissions.request"), false);
    assert.equal(bridgeCode.includes("enrol-origin"), false);

    // UI pages must NEVER request <all_urls> or wildcard host patterns.
    for (const uiScript of ["ui/popup.js", "ui/settings.js"]) {
      const code = readFileSync(path.join(distDir, target, uiScript), "utf8");
      assert.equal(code.includes("<all_urls>"), false, `${target}/${uiScript} must not reference <all_urls>`);
      assert.equal(code.includes("https://*/*"), false, `${target}/${uiScript} must not request https://*/*`);
    }
  }
});

test("compareStoreZipBuffers matches after stripping _metadata/ and META-INF/ and fails on tampering", () => {
  const pkg = JSON.parse(readFileSync(path.join(ROOT, "package.json"), "utf8")) as { version: string };
  const chromeZipPath = path.join(ROOT, "dist", `kyverify-chrome-${pkg.version}.zip`);
  const localBuf = readFileSync(chromeZipPath);
  const localEntries = readZipEntries(localBuf);

  // Simulate Chrome Web Store adding _metadata/verified_contents.json + AMO META-INF/manifest.mf.
  const storeEntries = [
    ...[...localEntries.entries()].map(([p, data]) => ({ path: p, data })),
    { path: "_metadata/verified_contents.json", data: Buffer.from('{"signed":true}') },
    { path: "META-INF/mozilla.rsa", data: Buffer.from("amo-signature") },
  ];
  const simulatedStoreZip = createDeterministicZip(storeEntries, 1795910400);
  const okRes = compareStoreZipBuffers(simulatedStoreZip, localBuf);
  assert.equal(okRes.ok, true);

  // Tampering a single byte in background.js MUST fail store comparison!
  const tamperedEntries = storeEntries.map((e) =>
    e.path === "background.js"
      ? { path: e.path, data: Buffer.concat([e.data, Buffer.from("// tampered\n")]) }
      : e,
  );
  const tamperedStoreZip = createDeterministicZip(tamperedEntries, 1795910400);
  const failRes = compareStoreZipBuffers(tamperedStoreZip, localBuf);
  assert.equal(failRes.ok, false);
  assert.ok(failRes.diffs.some((d) => d.includes("background.js")));
});

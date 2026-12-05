import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fillBrand, readPinnedWasm } from "../../scripts/build.mjs";
import { compareStoreZipBuffers } from "../../scripts/compare-store-package.mjs";
import { createDeterministicZip, readZipEntries } from "../../scripts/zip.mjs";
import { BUILTIN_HOSTED_ORIGINS } from "../../src/config/origins.js";
import { DEFAULT_REPORT_ENDPOINT_PINS } from "../../src/config/pins.js";

const ROOT = path.resolve(process.cwd());
const BRAND = JSON.parse(
  readFileSync(path.join(ROOT, "vendor", "ky-ui", "brand-build.json"), "utf8"),
) as { suite: string; products: Record<string, { title: string; manifest: { short_name: string } }> };
const VERIFY = BRAND.products["kyverify"]!;

test("built Chrome, Edge, and Firefox manifests satisfy all spec security constraints", () => {
  const distDir = path.join(ROOT, "dist");
  assert.equal(existsSync(distDir), true, "run npm run build before npm test");

  for (const target of ["chrome", "edge", "firefox"] as const) {
    const manifestPath = path.join(distDir, target, "manifest.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as Record<string, unknown>;

    // Display names come from ky-ui's generated brand-build.json, never a hand edit.
    assert.equal(manifest["name"], VERIFY.title);
    assert.equal(manifest["short_name"], VERIFY.manifest.short_name);
    // Chrome recommends a short_name of at most 12 characters.
    assert.ok((manifest["short_name"] as string).length <= 12);
    assert.equal((manifest["action"] as { default_title?: string }).default_title, VERIFY.title);
    const description = manifest["description"] as string;
    assert.ok(description.startsWith(`Verifies ${BRAND.suite} `), description);
    // Chrome caps the manifest description at 132 characters.
    assert.ok(description.length <= 132, description);
    assert.equal(manifest["manifest_version"], 3);

    // Zero web_accessible_resources and zero externally_connectable (spec §4, §9).
    assert.equal("web_accessible_resources" in manifest, false);
    assert.equal("externally_connectable" in manifest, false);

    // Strict extension CSP: no unsafe-inline, no unsafe-eval, no remote scripts. The one
    // exception, 'wasm-unsafe-eval' for KyVerify's packaged wasm, is in extension_pages only.
    const cspKeys = manifest["content_security_policy"] as Record<string, string> | undefined;
    assert.deepEqual(Object.keys(cspKeys ?? {}), ["extension_pages"]);
    const csp = cspKeys?.["extension_pages"];
    assert.ok(csp, `${target}: extension_pages CSP required`);
    assert.equal(csp.includes("unsafe-inline"), false);
    assert.equal(csp.replace("'wasm-unsafe-eval'", "").includes("unsafe-eval"), false);
    assert.ok(csp.includes("script-src 'self' 'wasm-unsafe-eval';"));
    assert.ok(csp.includes("connect-src 'self' https:;"));

    // The key worker and its pinned wasm ship in every build; only Chrome and Edge get the
    // offscreen document (and the owner-approved `offscreen` permission) that starts it.
    const perms = (manifest["permissions"] as string[] | undefined) ?? [];
    const offscreen = target !== "firefox";
    assert.equal(perms.includes("offscreen"), offscreen);
    assert.equal(existsSync(path.join(distDir, target, "offscreen", "keys.html")), offscreen);
    assert.equal(existsSync(path.join(distDir, target, "offscreen", "keys.js")), offscreen);
    for (const f of ["keys/worker.js", "wasm/pqwasm.wasm", "wasm/kyvcrypto.wasm", "wasm/kypost-pgp.wasm", "wasm/kycrypto_bg.wasm"]) {
      assert.equal(existsSync(path.join(distDir, target, f)), true, `${target}/${f}`);
    }

    // No <all_urls> or wildcard host in required host_permissions.
    const hosts = (manifest["host_permissions"] as string[] | undefined) ?? [];
    assert.equal(hosts.includes("<all_urls>"), false);
    assert.equal(hosts.includes("https://*/*"), false);
    assert.deepEqual(hosts, [
      "https://drive.krotri.app/*",
      "https://mail.krotri.app/*",
      "https://messages.krotri.app/*",
      "https://notes.krotri.app/*",
      "https://raw.githubusercontent.com/Busnes-app/kyverify-releases/*",
      "https://reports.krotri.app/*",
    ]);
    assert.deepEqual(hosts.slice(0, 4), BUILTIN_HOSTED_ORIGINS.map(({ origin }) => `${origin}/*`));
    assert.equal(DEFAULT_REPORT_ENDPOINT_PINS.endpointUrl, "https://reports.krotri.app/v1/report");
    assert.ok(hosts.includes(`${new URL(DEFAULT_REPORT_ENDPOINT_PINS.endpointUrl).origin}/*`));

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
      assert.ok(perms.includes("webRequestBlocking"));
      assert.ok(perms.includes("webRequestFilterResponse"));
    } else {
      const storage = manifest["storage"] as { managed_schema?: string } | undefined;
      assert.equal(storage?.managed_schema, "managed_schema.json");
      assert.equal(existsSync(path.join(distDir, target, "managed_schema.json")), true);
    }

    // Check bundled background & bridge scripts contain no eval() or new Function().
    const ownScripts = ["background.js", "content/bridge.js", "ui/popup.js", "ui/mismatch.js", "ui/settings.js", "keys/worker.js", "wasm/wasm_exec.js", "wasm/kycrypto.js"];
    for (const scriptRel of offscreen ? [...ownScripts, "offscreen/keys.js"] : ownScripts) {
      const code = readFileSync(path.join(distDir, target, scriptRel), "utf8");
      assert.equal(/\beval\s*\(/.test(code), false, `${target}/${scriptRel} must not call eval`);
      assert.equal(/\bnew\s+Function\s*\(/.test(code), false, `${target}/${scriptRel} must not call new Function`);
    }

    // Content script must NEVER request permissions or trigger enrolment.
    const bridgeCode = readFileSync(path.join(distDir, target, "content/bridge.js"), "utf8");
    assert.equal(bridgeCode.includes("permissions.request"), false);
    assert.equal(bridgeCode.includes("enrol-origin"), false);
    // ...and never talks to the key worker or loads wasm.
    assert.equal(bridgeCode.includes("kyverify:keycore"), false);
    assert.equal(bridgeCode.includes("WebAssembly"), false);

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

test("built UI pages carry the ky-ui display names and no unreplaced brand token", () => {
  for (const target of ["chrome", "edge", "firefox"] as const) {
    for (const page of ["popup", "mismatch", "settings"]) {
      const html = readFileSync(path.join(ROOT, "dist", target, "ui", `${page}.html`), "utf8");
      assert.equal(html.includes("{{"), false, `${target}/${page}.html has an unreplaced token`);
      assert.ok(html.includes(`<title>${VERIFY.title}`), `${target}/${page}.html title`);
    }
    if (target !== "firefox") {
      const schema = readFileSync(path.join(ROOT, "dist", target, "managed_schema.json"), "utf8");
      assert.equal(schema.includes("{{"), false);
      const reports = (JSON.parse(schema) as { properties: Record<string, { title: string }> })
        .properties["zentri_reports"]!;
      assert.equal(reports.title, `${BRAND.suite} security mismatch reports`);
    }
    const popup = readFileSync(path.join(ROOT, "dist", target, "ui", "popup.html"), "utf8");
    assert.ok(popup.includes(`>${BRAND.products["kydrive"]!.title} web</option>`));
  }
});

test("fillBrand takes every name from the brand config, so a rename is a ky-ui edit", () => {
  const brand = {
    suite: "Acme & Co",
    products: { kyverify: { title: "Acme <Verify>", manifest: { short_name: "Verify" } } },
  };
  assert.equal(
    fillBrand("{{kyverify}} by {{suite}} ({{kyverify.short}})", brand),
    "Acme <Verify> by Acme & Co (Verify)",
  );
  assert.equal(
    fillBrand("<title>{{kyverify}}</title>", brand, (v: string) => v.replace(/[&<>]/g, "_")),
    "<title>Acme _Verify_</title>",
  );
  assert.throws(() => fillBrand("{{kypost}}", brand), /Unknown brand token/);
  assert.throws(() => fillBrand("{{suite.short}}", brand), /Unknown brand token/);
  assert.throws(() => fillBrand("{{ kyverify }}", brand), /Unreplaced brand token/);
});

test("the build packages only wasm that matches wasm/SHA256SUMS", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "kyvwasm-"));
  try {
    mkdirSync(path.join(dir, "out"));
    const good = Buffer.from("\0asm-good");
    writeFileSync(path.join(dir, "out", "a.wasm"), good);
    writeFileSync(path.join(dir, "SHA256SUMS"), `${createHash("sha256").update(good).digest("hex")}  a.wasm\n`);
    assert.deepEqual([...readPinnedWasm(dir).keys()], ["a.wasm"]);
    writeFileSync(path.join(dir, "out", "extra.js"), "x");
    assert.throws(() => readPinnedWasm(dir), /does not list/);
    rmSync(path.join(dir, "out", "extra.js"));
    writeFileSync(path.join(dir, "out", "a.wasm"), Buffer.from("\0asm-evil"));
    assert.throws(() => readPinnedWasm(dir), /does not match/);
    rmSync(path.join(dir, "out", "a.wasm"));
    assert.throws(() => readPinnedWasm(dir), /missing/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

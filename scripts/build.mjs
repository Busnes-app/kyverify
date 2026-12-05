/**
 * Reproducible build script for Krotri Verify (KyVerify).
 *
 * Outputs:
 *   <outDir>/chrome/            unpacked Chrome MV3 extension
 *   <outDir>/edge/              unpacked Edge MV3 extension
 *   <outDir>/firefox/           unpacked desktop Firefox MV3 extension
 *   <outDir>/kyverify-chrome-<version>.zip
 *   <outDir>/kyverify-edge-<version>.zip
 *   <outDir>/kyverify-firefox-<version>.xpi
 *   <outDir>/SHA256SUMS
 *
 * Determinism guarantees:
 * - Pinned esbuild configuration, no minification obfuscation beyond explicit config,
 *   no source maps, no timestamps.
 * - SOURCE_DATE_EPOCH from environment or latest git commit timestamp.
 * - Sorted zip entries with fixed permissions (0644) and UTC DOS mtime.
 *
 * Display names come from ky-ui's vendor/ky-ui/brand-build.json: the manifest and UI HTML
 * carry {{suite}}, {{<product>}} and {{<product>.short}} tokens that fillBrand replaces.
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";
import { ICON_SIZES, ICON_TONES, renderShieldPng } from "./generate-icons.mjs";
import { createDeterministicZip } from "./zip.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

function resolveSourceDateEpoch() {
  if (process.env.SOURCE_DATE_EPOCH && /^\d+$/.test(process.env.SOURCE_DATE_EPOCH)) {
    return Number(process.env.SOURCE_DATE_EPOCH);
  }
  try {
    const out = execFileSync("git", ["log", "-1", "--format=%ct"], {
      cwd: ROOT,
      encoding: "utf8",
    }).trim();
    if (/^\d+$/.test(out)) {
      return Number(out);
    }
  } catch {
    // Fall back to fixed epoch if git metadata is unavailable (e.g. tarball build).
  }
  return 1795910400; // 2026-11-29T00:00:00Z
}

const BRAND = JSON.parse(readFileSync(path.join(ROOT, "vendor", "ky-ui", "brand-build.json"), "utf8"));

const HTML_ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const escapeHtml = (value) => value.replace(/[&<>"']/g, (c) => HTML_ESCAPES[c]);

/** Replaces brand tokens with ky-ui names; throws on an unknown or malformed token. */
export function fillBrand(text, brand = BRAND, escape = (value) => value) {
  const out = text.replace(/\{\{([a-z-]+)(\.short)?\}\}/g, (token, id, short) => {
    if (id === "suite" && !short) return escape(brand.suite);
    const product = Object.hasOwn(brand.products, id) ? brand.products[id] : undefined;
    if (!product) throw new Error(`Unknown brand token ${token}`);
    return escape(short ? product.manifest.short_name : product.title);
  });
  if (out.includes("{{")) throw new Error(`Unreplaced brand token in: ${text}`);
  return out;
}

function sha256Hex(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

function collectFilesRecursive(dir, baseDir = dir) {
  const results = [];
  const names = readdirSync(dir).sort();
  for (const name of names) {
    const full = path.join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      results.push(...collectFilesRecursive(full, baseDir));
    } else if (st.isFile()) {
      const rel = path.relative(baseDir, full).replace(/\\/g, "/");
      results.push({ path: rel, data: readFileSync(full) });
    }
  }
  return results;
}

/**
 * The wasm crypto from wasm/build.sh, refused unless every file matches wasm/SHA256SUMS
 * (design §6: each library pinned by hash and built reproducibly).
 */
export function readPinnedWasm(dir = path.join(ROOT, "wasm")) {
  const files = new Map();
  for (const line of readFileSync(path.join(dir, "SHA256SUMS"), "utf8").trim().split("\n")) {
    const m = /^([0-9a-f]{64}) {2}([A-Za-z0-9_.-]+)$/.exec(line);
    if (!m) throw new Error(`wasm/SHA256SUMS: bad line ${JSON.stringify(line)}`);
    let data;
    try {
      data = readFileSync(path.join(dir, "out", m[2]));
    } catch {
      throw new Error(`wasm/out/${m[2]} missing: run wasm/build.sh first`);
    }
    if (sha256Hex(data) !== m[1]) throw new Error(`wasm/out/${m[2]} does not match wasm/SHA256SUMS`);
    files.set(m[2], data);
  }
  if (readdirSync(path.join(dir, "out")).length !== files.size) throw new Error("wasm/out has files SHA256SUMS does not list");
  return files;
}

function mergeManifest(base, target) {
  return {
    ...base,
    ...target,
  };
}

export async function buildAll(options = {}) {
  const outRoot = path.resolve(ROOT, options.outDir ?? "dist");
  const sourceDateEpoch = options.sourceDateEpoch ?? resolveSourceDateEpoch();
  const pkg = JSON.parse(readFileSync(path.join(ROOT, "package.json"), "utf8"));
  const version = pkg.version;

  rmSync(outRoot, { recursive: true, force: true });
  mkdirSync(outRoot, { recursive: true });

  const baseManifest = JSON.parse(
    readFileSync(path.join(ROOT, "manifests", "base.json"), "utf8"),
    (_key, value) => (typeof value === "string" ? fillBrand(value) : value),
  );
  baseManifest.version = version;

  const targets = [
    // Chrome and Edge run the key worker in an offscreen document; Firefox in its background page.
    { name: "chrome", ext: "zip", hasManagedSchema: true, offscreen: true },
    { name: "edge", ext: "zip", hasManagedSchema: true, offscreen: true },
    { name: "firefox", ext: "xpi", hasManagedSchema: false, offscreen: false },
  ];

  // Bundle each entrypoint once deterministically.
  const entrySpecs = [
    { src: "src/background/main.ts", out: "background.js", format: "esm" },
    { src: "src/content/bridge.ts", out: "content/bridge.js", format: "iife" },
    { src: "src/ui/popup.ts", out: "ui/popup.js", format: "esm" },
    { src: "src/ui/mismatch.ts", out: "ui/mismatch.js", format: "esm" },
    { src: "src/ui/settings.ts", out: "ui/settings.js", format: "esm" },
    { src: "src/ui/link.ts", out: "ui/link.js", format: "esm" },
    { src: "src/keys/worker.ts", out: "keys/worker.js", format: "esm" },
    { src: "src/offscreen/keys.ts", out: "offscreen/keys.js", format: "esm" },
  ];

  const bundledOutputs = new Map();
  for (const spec of entrySpecs) {
    const res = await esbuild.build({
      entryPoints: [path.join(ROOT, spec.src)],
      bundle: true,
      format: spec.format,
      platform: "browser",
      target: ["chrome126", "firefox128"],
      write: false,
      sourcemap: false,
      minify: false,
      legalComments: "none",
      charset: "utf8",
      logLevel: "silent",
    });
    const file = res.outputFiles[0];
    if (!file) {
      throw new Error(`esbuild produced no output for ${spec.src}`);
    }
    bundledOutputs.set(spec.out, Buffer.from(file.contents));
  }

  // Generate deterministic shield PNG icons.
  const icons = new Map();
  for (const tone of ICON_TONES) {
    for (const size of ICON_SIZES) {
      icons.set(`icons/shield-${tone}-${size}.png`, renderShieldPng(tone, size));
    }
  }

  const staticUiFiles = [
    "ui/common.css",
    "ui/popup.html",
    "ui/mismatch.html",
    "ui/settings.html",
    "ui/link.html",
  ].map((rel) => {
    const data = readFileSync(path.join(ROOT, "src", rel));
    return {
      rel,
      data: rel.endsWith(".html") ? Buffer.from(fillBrand(data.toString("utf8"), BRAND, escapeHtml)) : data,
    };
  });

  const offscreenHtml = Buffer.from(
    fillBrand(readFileSync(path.join(ROOT, "src", "offscreen", "keys.html"), "utf8"), BRAND, escapeHtml),
  );
  const wasmFiles = readPinnedWasm();

  const managedSchema = fillBrand(
    readFileSync(path.join(ROOT, "manifests", "managed_schema.json"), "utf8"),
    BRAND,
    (value) => JSON.stringify(value).slice(1, -1),
  );
  const checksumLines = [];

  for (const target of targets) {
    const targetDir = path.join(outRoot, target.name);
    mkdirSync(path.join(targetDir, "content"), { recursive: true });
    mkdirSync(path.join(targetDir, "ui"), { recursive: true });
    mkdirSync(path.join(targetDir, "icons"), { recursive: true });
    mkdirSync(path.join(targetDir, "keys"), { recursive: true });
    mkdirSync(path.join(targetDir, "wasm"), { recursive: true });
    if (target.offscreen) {
      mkdirSync(path.join(targetDir, "offscreen"), { recursive: true });
      writeFileSync(path.join(targetDir, "offscreen", "keys.html"), offscreenHtml);
    }

    const overrideManifest = JSON.parse(
      readFileSync(path.join(ROOT, "manifests", `${target.name}.json`), "utf8"),
    );
    const merged = mergeManifest(baseManifest, overrideManifest);
    writeFileSync(
      path.join(targetDir, "manifest.json"),
      `${JSON.stringify(merged, null, 2)}\n`,
      "utf8",
    );

    if (target.hasManagedSchema) {
      writeFileSync(path.join(targetDir, "managed_schema.json"), managedSchema);
    }

    for (const [rel, buf] of bundledOutputs.entries()) {
      if (rel.startsWith("offscreen/") && !target.offscreen) continue;
      writeFileSync(path.join(targetDir, rel), buf);
    }
    for (const [name, buf] of wasmFiles) {
      writeFileSync(path.join(targetDir, "wasm", name), buf);
    }
    for (const [rel, buf] of icons.entries()) {
      writeFileSync(path.join(targetDir, rel), buf);
    }
    for (const item of staticUiFiles) {
      writeFileSync(path.join(targetDir, item.rel), item.data);
    }

    const entries = collectFilesRecursive(targetDir);
    for (const entry of entries) {
      checksumLines.push(`${sha256Hex(entry.data)}  ${target.name}/${entry.path}`);
    }

    const archiveName = `kyverify-${target.name}-${version}.${target.ext}`;
    const archiveBuf = createDeterministicZip(entries, sourceDateEpoch);
    writeFileSync(path.join(outRoot, archiveName), archiveBuf);
    checksumLines.push(`${sha256Hex(archiveBuf)}  ${archiveName}`);
  }

  checksumLines.sort();
  writeFileSync(path.join(outRoot, "SHA256SUMS"), `${checksumLines.join("\n")}\n`, "utf8");

  return { outRoot, sourceDateEpoch, version, checksumLines };
}

if (
  process.argv[1] &&
  path.basename(process.argv[1]) === "build.mjs" &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  const outArgIdx = process.argv.indexOf("--out-dir");
  const outDir = outArgIdx >= 0 ? process.argv[outArgIdx + 1] : undefined;
  const result = await buildAll({ outDir });
  console.log(
    `Built kyverify ${result.version} (SOURCE_DATE_EPOCH=${result.sourceDateEpoch}) into ${result.outRoot}`,
  );
}

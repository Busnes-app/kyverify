/**
 * Refreshes vendor/ky-ui from a ky-ui checkout: the brand config, ky-ui's generated
 * brand-build.json, its brand and vendor checks, and a VERSION with their hashes.
 *
 *   node scripts/sync-ky-ui.mjs /path/to/ky-ui [--brand-config=/path/to/brand.json]
 *
 * kyverify is outside ky-ui's sync inventory, so this follows ky-ui's documented
 * "build outside the sync inventory" path. A rename is a ky-ui edit, this, and a rebuild.
 */

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const [kyUi, ...flags] = process.argv.slice(2);
if (!kyUi) throw new Error("Usage: sync-ky-ui.mjs /path/to/ky-ui [--brand-config=FILE]");
const configFlag = flags.find((f) => f.startsWith("--brand-config="));
const config = configFlag ? path.resolve(configFlag.slice(15)) : path.join(kyUi, "src", "brand.json");

const { buildBrand } = await import(pathToFileURL(path.resolve(kyUi, "scripts", "brand.mjs")).href);
const pkg = JSON.parse(readFileSync(path.join(kyUi, "package.json"), "utf8"));
const bytes = {
  "brand.json": readFileSync(config),
  "check-brand.mjs": readFileSync(path.join(kyUi, "src", "check-brand.mjs")),
  "check-vendor.mjs": readFileSync(path.join(kyUi, "src", "check-vendor.mjs")),
};
bytes["brand-build.json"] = buildBrand(JSON.parse(bytes["brand.json"]));
const files = Object.fromEntries(
  Object.entries(bytes).map(([f, b]) => [f, createHash("sha256").update(b).digest("hex")]),
);
bytes.VERSION = Buffer.from(
  `${JSON.stringify({ version: pkg.version, source: "https://github.com/Busnes-app/ky-ui", files }, null, 2)}\n`,
);

const out = path.join(ROOT, "vendor", "ky-ui");
mkdirSync(out, { recursive: true });
for (const [file, data] of Object.entries(bytes)) writeFileSync(path.join(out, file), data);
console.log(`vendor/ky-ui refreshed from ky-ui ${pkg.version}`);

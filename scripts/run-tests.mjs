/**
 * Compiles TypeScript unit tests with esbuild into .test-dist/ and runs them
 * with Node's built-in test runner (node --test).
 */

import { spawnSync } from "node:child_process";
import { mkdirSync, readdirSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const TEST_SRC_DIR = path.join(ROOT, "tests", "unit");
const TEST_OUT_DIR = path.join(ROOT, ".test-dist");

rmSync(TEST_OUT_DIR, { recursive: true, force: true });
mkdirSync(TEST_OUT_DIR, { recursive: true });

const testFiles = readdirSync(TEST_SRC_DIR)
  .filter((f) => f.endsWith(".test.ts"))
  .sort()
  .map((f) => path.join(TEST_SRC_DIR, f));

await esbuild.build({
  entryPoints: testFiles,
  outdir: TEST_OUT_DIR,
  bundle: true,
  format: "esm",
  platform: "node",
  target: ["node24"],
  packages: "external",
  outExtension: { ".js": ".mjs" },
  sourcemap: "inline",
  logLevel: "silent",
});

const builtTests = readdirSync(TEST_OUT_DIR)
  .filter((f) => f.endsWith(".mjs"))
  .sort()
  .map((f) => path.join(TEST_OUT_DIR, f));

const res = spawnSync(process.execPath, ["--test", ...builtTests], {
  cwd: ROOT,
  stdio: "inherit",
});

rmSync(TEST_OUT_DIR, { recursive: true, force: true });
process.exit(res.status ?? 1);

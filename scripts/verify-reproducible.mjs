/**
 * Proves two independent clean builds are byte-for-byte identical (spec §8, §11).
 */

import { readFileSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildAll } from "./build.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const fixedEpoch = process.env.SOURCE_DATE_EPOCH
  ? Number(process.env.SOURCE_DATE_EPOCH)
  : 1795910400;

const dirA = path.join(ROOT, "dist-repro-a");
const dirB = path.join(ROOT, "dist-repro-b");

try {
  await buildAll({ outDir: dirA, sourceDateEpoch: fixedEpoch });
  await buildAll({ outDir: dirB, sourceDateEpoch: fixedEpoch });

  const sumsA = readFileSync(path.join(dirA, "SHA256SUMS"), "utf8");
  const sumsB = readFileSync(path.join(dirB, "SHA256SUMS"), "utf8");

  if (sumsA !== sumsB) {
    console.error("REPRODUCIBILITY FAILURE: SHA256SUMS differ between two clean builds!");
    process.exit(1);
  }

  // Also compare raw archive bytes directly.
  const pkg = JSON.parse(readFileSync(path.join(ROOT, "package.json"), "utf8"));
  const archives = [
    `kyverify-chrome-${pkg.version}.zip`,
    `kyverify-edge-${pkg.version}.zip`,
    `kyverify-firefox-${pkg.version}.xpi`,
  ];
  for (const name of archives) {
    const a = readFileSync(path.join(dirA, name));
    const b = readFileSync(path.join(dirB, name));
    if (!a.equals(b)) {
      console.error(`REPRODUCIBILITY FAILURE: archive ${name} bytes differ!`);
      process.exit(1);
    }
  }

  console.log(`Reproducibility verified: 2 independent clean builds are byte-identical (SOURCE_DATE_EPOCH=${fixedEpoch}).`);
  console.log(sumsA.split("\n").filter((l) => l.endsWith(".zip") || l.endsWith(".xpi")).join("\n"));
} finally {
  rmSync(dirA, { recursive: true, force: true });
  rmSync(dirB, { recursive: true, force: true });
}

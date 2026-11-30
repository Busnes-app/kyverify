/**
 * Compares a browser store extension package against a locally built release
 * archive after stripping store-added signature metadata:
 *   - Chrome / Edge Web Store: _metadata/
 *   - Firefox Add-ons (AMO):   META-INF/
 *
 * Usage:
 *   node scripts/compare-store-package.mjs <store-package.zip|xpi> <local-build.zip|xpi>
 */

import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readZipEntries } from "./zip.mjs";

const STORE_METADATA_PREFIXES = ["_metadata/", "META-INF/"];

function isStoreMetadataPath(entryPath) {
  return STORE_METADATA_PREFIXES.some((prefix) => entryPath.startsWith(prefix));
}

export function compareStoreZipBuffers(storeBuf, localBuf) {
  const storeEntries = readZipEntries(storeBuf);
  const localEntries = readZipEntries(localBuf);

  const filteredStore = new Map();
  for (const [k, v] of storeEntries.entries()) {
    if (!isStoreMetadataPath(k)) {
      filteredStore.set(k, v);
    }
  }

  const diffs = [];
  for (const [k, localData] of localEntries.entries()) {
    const storeData = filteredStore.get(k);
    if (!storeData) {
      diffs.push(`missing in store package: ${k}`);
    } else if (!localData.equals(storeData)) {
      diffs.push(`content differs: ${k}`);
    }
  }
  for (const k of filteredStore.keys()) {
    if (!localEntries.has(k)) {
      diffs.push(`unexpected file in store package: ${k}`);
    }
  }

  return { ok: diffs.length === 0, diffs, comparedFileCount: localEntries.size };
}

if (
  process.argv[1] &&
  path.basename(process.argv[1]) === "compare-store-package.mjs" &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  const storePath = process.argv[2];
  const localPath = process.argv[3];
  if (!storePath || !localPath) {
    console.error("Usage: node scripts/compare-store-package.mjs <store-pkg> <local-pkg>");
    process.exit(2);
  }
  const res = compareStoreZipBuffers(readFileSync(storePath), readFileSync(localPath));
  if (!res.ok) {
    console.error("Store package mismatch:\n" + res.diffs.join("\n"));
    process.exit(1);
  }
  console.log(`Store package matches local build byte-for-byte (${res.comparedFileCount} files).`);
}

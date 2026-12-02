# Reproducible Builds

Anyone can rebuild **Zentri.me Verify** (`kyverify`) from a tagged commit and prove the output matches the published Chrome Web Store, Edge Add-ons, and Firefox Add-ons (AMO) packages byte-for-byte (spec §8).

## Build command

Requires the pinned Node version in `package.json` (`24.22.3`).

```bash
npm ci --ignore-scripts
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) npm run build
```

This builds unpacked directories (`dist/chrome`, `dist/edge`, `dist/firefox`), deterministic archives (`dist/kyverify-chrome-<version>.zip`, `dist/kyverify-edge-<version>.zip`, `dist/kyverify-firefox-<version>.xpi`), and `dist/SHA256SUMS`.

## Prove two clean builds are byte-identical

```bash
npm run verify:reproducible
```

This runs two independent clean builds into separate directories using the same `SOURCE_DATE_EPOCH` and asserts identical `SHA256SUMS` and archive bytes.

## Match a store package to source

Browser stores append their own signature metadata directories (`_metadata/` on Chrome/Edge, `META-INF/` on AMO). To verify a downloaded store package against a local build:

```bash
node scripts/compare-store-package.mjs <store-package.zip-or-xpi> dist/kyverify-chrome-0.1.0.zip
```

The script strips only `_metadata/` and `META-INF/` from the store package and requires every remaining file to match byte-for-byte with no extra or missing files.

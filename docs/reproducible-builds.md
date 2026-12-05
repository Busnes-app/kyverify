# Reproducible Builds

Anyone can rebuild **Krotri Verify** (`kyverify`) from a tagged commit and prove the output matches the published Chrome Web Store, Edge Add-ons, and Firefox Add-ons (AMO) packages byte-for-byte (spec §8).

## Build command

Requires the pinned Node version in `package.json` (`24.22.3`), and for the wasm: Go (it fetches
the toolchain `wasm/pins` names), git, rustup, and `wasm-bindgen-cli` at the version `wasm/pins`
names (`cargo install --locked wasm-bindgen-cli --version 0.2.130`).

```bash
bash wasm/build.sh
npm ci --ignore-scripts
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) npm run build
```

This builds unpacked directories (`dist/chrome`, `dist/edge`, `dist/firefox`), deterministic archives (`dist/kyverify-chrome-<version>.zip`, `dist/kyverify-edge-<version>.zip`, `dist/kyverify-firefox-<version>.xpi`), and `dist/SHA256SUMS`.

### The wasm crypto

`wasm/build.sh` builds each library from the source `wasm/pins` names, then checks every output
against the committed `wasm/SHA256SUMS`:

- ky-primitives `cmd/pqwasm` (X-Wing, hybridsig), by module version and its `h1:` hash;
- KyPost's `backend/cmd/pgpwasm` (gopenpgp v3, OpenPGP v6), by pseudo-version and `h1:` hash;
- KyVerify's own `wasm/kyvcrypto` (the age `mlkem768x25519` recipient, Argon2id), from `go.sum`;
- KyMessages' `web/crypto` (vodozemac), by commit, with its `Cargo.lock`. Its generated glue must
  equal the `kycrypto.js` KyMessages tracks.

Go wasm is built with `-trimpath -buildvcs=false -ldflags='-s -w -buildid='`, and is identical
on any host. Rust paths are remapped as KyMessages does. Cargo also hashes `rustc -vV`, which
names the host, into every crate's metadata, and so into the code: an arm64 host gave different
bytes. `wasm/rustc-pin-host` answers that one query with the host `wasm/pins` names
(`x86_64-unknown-linux-gnu`); everything else goes to the real rustc. An x86_64 host that
reports itself as aarch64 reproduces the arm64 bytes exactly, which shows this is the only host
input. `wasm-bindgen` drops the name and producers sections. CI builds on x64 and arm64, and
both must match. `npm run build`
refuses any `wasm/out` file that differs from `wasm/SHA256SUMS`. To move a pin, edit `wasm/pins`,
run `bash wasm/build.sh --update`, and review the new sums.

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

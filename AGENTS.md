# KyVerify (Krotri Verify)

## Purpose

**KyVerify** (shipped as **Krotri Verify**) is the MV3 browser extension for Chrome, Edge, and desktop Firefox that verifies KyDrive, KyPost, KyMessages, and KyNotes web app releases against signed, Sigsum-logged manifests. Firefox for Android is never supported.

## Ownership

- Manifest verification, RFC 8785 JCS canonicalization, `hybridsig` (ML-DSA-65 + Ed25519), Sigsum v2 offline proofs, CSP base-policy enforcement, HPKE report sealing, and boundary/verdict logic: `src/core/`, `src/config/`, `src/protocol/`.
- MV3 background verifier (Chrome/Edge DNR, Firefox `filterResponseData` + blocking `onHeadersReceived`, SW/cache clearing, notifications, reporting) and isolated-world content bridge: `src/background/`, `src/content/`. The bridge runs in every frame of an enrolled origin; subframes only report violations, and only the top frame handshakes.
- Extension UI pages (pop-up, mismatch report page, settings with the unlock passphrase): `src/ui/`.
- Key store and crypto core (design §6): `src/keys/` (the key worker, its IndexedDB store, the wasm engine and its request API), `src/offscreen/` (the Chrome/Edge offscreen document that starts the worker), `src/background/keycore.ts` (the background's client; Firefox starts the worker itself).
- KyDrive device link (design §6): `src/background/kydrive-link.ts` (the flow), `src/keys/kydrive.ts` (KyDrive's own vault wasm in the key worker), `src/protocol/relay.ts` and the bridge's relay (the background's requests to a verified KyDrive tab), `src/ui/link.ts` (the link page, with the unlock prompt).
- Pinned wasm crypto sources and their build: `wasm/` (`pins`, `build.sh`, `SHA256SUMS`, and KyVerify's own Go glue `wasm/kyvcrypto`).
- Browser manifests and managed policy schema: `manifests/`.
- Reproducible build, deterministic zip/icon generators, store package comparison, ky-ui brand sync, and test runner: `scripts/`.
- Vendored ky-ui brand files (never edit by hand): `vendor/ky-ui/`.
- The opt-in report endpoint `kyverify-reports` (reports.krotri.app; Go, standard library only) and its owner runbook: `reports/`, `docs/runbooks/report-endpoint.md`. It shares nothing with the app servers and keeps no IP addresses (see the runbook).
- Release signing tool `kyverify-release` (Go: offline signer on ky-primitives `hybridsig`, Sigsum logging via sigsum-go, release feed, log monitor) and its public production trust: `release/`, `release/trust/`. Its log monitor workflow: `.github/workflows/release-log-monitor.yml`.
- Design spec and contracts: `docs/`; release flow and the owner's key ceremony: `docs/release-signing.md`, `docs/runbooks/`.

## Local Contracts

- Display names (**Krotri Verify**, the suite and the app names) come from ky-ui's generated `vendor/ky-ui/brand-build.json`: `src/config/brand.ts` in code, `{{suite}}`, `{{<product>}}` and `{{<product>.short}}` tokens in `manifests/` and `src/ui/*.html` (filled by `scripts/build.mjs`). Never hand-code a name. To rename, change ky-ui, run `npm run sync:ky-ui -- /path/to/ky-ui`, and rebuild. Repo, package, code, storage and managed-policy identifiers stay `kyverify`/`zentri_*`.
- `release/build-desktop.sh` pins the Go toolchain, enables `runtime/secret`, embeds the public Qt comparison tool and injects the vendored Verify title. The GUI runs on the preparation host with no key drives. Require the protected Linux amd64 binary and local text console for every release-key operation. Go reads approval, rechecks the offline host, reviewed digest and key ID, then repeats the signed release line. Never take approval from arguments or GUI. Use separate USB disks, ext4 on LUKS2 for keys and a plain TRANSFER disk for public files. Linux owns token enrollment and unlock. Neither workflow submits or publishes.
- The release manifest rules in `release/manifest.go` mirror `src/core/manifest.ts`; change both together. `release/testdata/interop` is a TEST-ONLY Go-signed envelope that `tests/unit/release-tools-interop.test.ts` verifies with the extension's verifier; regenerate it with `go test ./... -run TestInteropGolden -update` in `release/`.
- Never commit or generate production release-signing keys, Sigsum log keys, or `reports.krotri.app` private keys. Production public pins in `src/config/pins.ts` are populated by the owner at release time; automated tests use explicitly marked test-only keys in `tests/fixtures/test-keys.ts`.
- Private keys are decrypted only in the key worker (`src/keys/worker.ts`). No reply from it carries a private key, a seed or a session key (one exception: KyDrive's recovery key, made at link and shown once on the link page); only the background may send it requests (the offscreen document checks the sender). Every stored key's AAD binds its (origin, account), id, kind and public key.
- `wasm/out` is built, never committed. Every file in it must match `wasm/SHA256SUMS`; `npm run build` refuses anything else. To move a pin, edit `wasm/pins`, run `bash wasm/build.sh --update`, and commit the new sums.
- `tests/fixtures/passphrase-vectors.json` comes from OpenSSL and node:crypto (`scripts/gen-passphrase-vectors.mjs`), never from KyVerify's own code.
- Extension manifests must declare no `web_accessible_resources`, no `externally_connectable`, no `gecko_android`, and a strict `extension_pages` CSP with no `unsafe-inline`, `unsafe-eval`, or remote code. Its one exception is `'wasm-unsafe-eval'`, for KyVerify's own packaged wasm, in `extension_pages` only.
- Only the background drives the content script's relay (`isBackgroundSender`), and only with requests it built: a page, a content script or a UI page can't. The link runs only from KyVerify's link page, for a tab whose top document is a verified KyDrive release.
- Any new browser permission or host permission requires owner approval and must be documented in `docs/permissions.md`.
- Managed configuration keys must match `docs/specs/2026-11-29-kyverify-design.md` §5 and `manifests/managed_schema.json`; `zentri_reports` may only disable Krotri reporting (`"off"`) and never force it on.

## Work Guidance

- Keep runtime dependencies minimal and pinned to exact versions in `package.json` and `package-lock.json`; install with `npm ci --ignore-scripts`.
- Validate all untrusted data at boundaries (`src/core/` pure functions); never use `eval`, `new Function`, or `innerHTML` with untrusted input.
- Every security property must have a test that fails if its defence is removed.

## Verification

- `bash wasm/build.sh` — builds the pinned wasm into `wasm/out` and checks it against `wasm/SHA256SUMS` (needs Go, git, rustup and `wasm-bindgen-cli` 0.2.130). Run it before `npm run build`.
- `npm run lint` — ESLint across `src/`, `tests/`, and `scripts/`.
- `npm run typecheck` — strict `tsc --noEmit`.
- `npm run check:brand` — vendored ky-ui hashes, and no old product names in user-facing files.
- `npm run build` — reproducible Chrome, Edge, and Firefox MV3 builds plus `SHA256SUMS`.
- `npm test` — unit and security property suite (`tests/unit/`).
- `npm run verify:reproducible` — proves two independent clean builds are byte-identical.
- `cd release && bash build-desktop.sh && QT_QPA_PLATFORM=offscreen /usr/bin/python3 -B test_desktop.py` — Linux signer build and public review tests (system PyQt6). Use test-only keys in temporary directories. Physical unlock and the two-host comparison belong to the owner’s offline ceremony.
- `cd release && GOTOOLCHAIN=go1.27.4 GOEXPERIMENT=nodwarf5,runtimesecret GOAMD64=v1 go test -count=1 ./...` — protected signer path on Linux amd64.
- `cd release && gofmt -l . && go vet ./... && go test -race -count=1 ./...` — signer, Sigsum submit, feed and log monitor against an in-memory Sigsum log (Go 1.27).
- `cd reports && gofmt -l . && go vet ./... && go test -race -count=1 ./...` — report endpoint (Go 1.27). `testdata/sealed-report.json` is sealed by the extension's own code: regenerate it with `node scripts/gen-report-vector.mjs "$PWD"` after a change to the payload or the seal.
- `npm run test:browser` — headless Chromium MV3 extension test: DNR enforcement, the 16-kind substituted-page matrix, changed files, service worker, cache and back-forward (`tests/browser/chrome-extension.test.mjs`); then the key-store gate (`tests/browser/chrome-keys.test.mjs`) and the KyDrive link gate (`tests/browser/chrome-kydrive.test.mjs`).
- `npm run test:browser:firefox` — headless desktop Firefox over geckodriver: `filterResponseData` on every response type, handshake and port (`tests/browser/firefox-extension.test.mjs`), then the key-store and KyDrive link gates (`tests/browser/firefox-keys.test.mjs`, `firefox-kydrive.test.mjs`; set `FIREFOX_BIN` and `GECKODRIVER` if not on `PATH`).
- Which test proves which §11 gate, per browser, and what is unproven: `docs/gates.md`. Keep it current when a gate test changes.

## Child DOX Index

None.

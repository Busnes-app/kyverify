# KyVerify (Krotri Verify)

## Purpose

**KyVerify** (shipped as **Krotri Verify**) is the MV3 browser extension for Chrome, Edge, and desktop Firefox that verifies KyDrive, KyPost, KyMessages, and KyNotes web app releases against signed, Sigsum-logged manifests. Firefox for Android is never supported.

## Ownership

- Manifest verification, RFC 8785 JCS canonicalization, `hybridsig` (ML-DSA-65 + Ed25519), Sigsum v2 offline proofs, CSP base-policy enforcement, HPKE report sealing, and boundary/verdict logic: `src/core/`, `src/config/`, `src/protocol/`.
- MV3 background verifier (Chrome/Edge DNR, Firefox `filterResponseData` + blocking `onHeadersReceived`, SW/cache clearing, notifications, reporting) and isolated-world content bridge: `src/background/`, `src/content/`. The bridge runs in every frame of an enrolled origin; subframes only report violations, and only the top frame handshakes.
- Extension UI pages (pop-up, mismatch report page, settings): `src/ui/`.
- Browser manifests and managed policy schema: `manifests/`.
- Reproducible build, deterministic zip/icon generators, store package comparison, ky-ui brand sync, and test runner: `scripts/`.
- Vendored ky-ui brand files (never edit by hand): `vendor/ky-ui/`.
- The opt-in report endpoint `kyverify-reports` (reports.krotri.app; Go, standard library only) and its owner runbook: `reports/`, `docs/runbooks/report-endpoint.md`. It shares nothing with the app servers and keeps no IP addresses (see the runbook).
- Release signing tool `kyverify-release` (Go: offline signer on ky-primitives `hybridsig`, Sigsum logging via sigsum-go, release feed, log monitor) and its public production trust: `release/`, `release/trust/`. Its log monitor workflow: `.github/workflows/release-log-monitor.yml`.
- Design spec and contracts: `docs/`; release flow and the owner's key ceremony: `docs/release-signing.md`, `docs/runbooks/`.

## Local Contracts

- Display names (**Krotri Verify**, the suite and the app names) come from ky-ui's generated `vendor/ky-ui/brand-build.json`: `src/config/brand.ts` in code, `{{suite}}`, `{{<product>}}` and `{{<product>.short}}` tokens in `manifests/` and `src/ui/*.html` (filled by `scripts/build.mjs`). Never hand-code a name. To rename, change ky-ui, run `npm run sync:ky-ui -- /path/to/ky-ui`, and rebuild. Repo, package, code, storage and managed-policy identifiers stay `kyverify`/`zentri_*`.
- The release manifest rules in `release/manifest.go` mirror `src/core/manifest.ts`; change both together. `release/testdata/interop` is a TEST-ONLY Go-signed envelope that `tests/unit/release-tools-interop.test.ts` verifies with the extension's verifier; regenerate it with `go test ./... -run TestInteropGolden -update` in `release/`.
- Never commit or generate production release-signing keys, Sigsum log keys, or `reports.krotri.app` private keys. Production public pins in `src/config/pins.ts` are populated by the owner at release time; automated tests use explicitly marked test-only keys in `tests/fixtures/test-keys.ts`.
- Extension manifests must declare no `web_accessible_resources`, no `externally_connectable`, no `gecko_android`, and a strict `extension_pages` CSP with no `unsafe-inline`, `unsafe-eval`, or remote code.
- Any new browser permission or host permission requires owner approval and must be documented in `docs/permissions.md`.
- Managed configuration keys must match `docs/specs/2026-11-29-kyverify-design.md` §5 and `manifests/managed_schema.json`; `zentri_reports` may only disable Krotri reporting (`"off"`) and never force it on.

## Work Guidance

- Keep runtime dependencies minimal and pinned to exact versions in `package.json` and `package-lock.json`; install with `npm ci --ignore-scripts`.
- Validate all untrusted data at boundaries (`src/core/` pure functions); never use `eval`, `new Function`, or `innerHTML` with untrusted input.
- Every security property must have a test that fails if its defence is removed.

## Verification

- `npm run lint` — ESLint across `src/`, `tests/`, and `scripts/`.
- `npm run typecheck` — strict `tsc --noEmit`.
- `npm run check:brand` — vendored ky-ui hashes, and no old product names in user-facing files.
- `npm run build` — reproducible Chrome, Edge, and Firefox MV3 builds plus `SHA256SUMS`.
- `npm test` — unit and security property suite (`tests/unit/`).
- `npm run verify:reproducible` — proves two independent clean builds are byte-identical.
- `cd release && gofmt -l . && go vet ./... && go test -race -count=1 ./...` — signer, Sigsum submit, feed and log monitor against an in-memory Sigsum log (Go 1.27).
- `cd reports && gofmt -l . && go vet ./... && go test -race -count=1 ./...` — report endpoint (Go 1.27). `testdata/sealed-report.json` is sealed by the extension's own code: regenerate it with `node scripts/gen-report-vector.mjs "$PWD"` after a change to the payload or the seal.
- `npm run test:browser` — headless Chromium MV3 extension test: DNR enforcement, the 16-kind substituted-page matrix, changed files, service worker, cache and back-forward (`tests/browser/chrome-extension.test.mjs`).
- `npm run test:browser:firefox` — headless desktop Firefox over geckodriver: `filterResponseData` on every response type, handshake and port (`tests/browser/firefox-extension.test.mjs`; set `FIREFOX_BIN` and `GECKODRIVER` if not on `PATH`).
- Which test proves which §11 gate, per browser, and what is unproven: `docs/gates.md`. Keep it current when a gate test changes.

## Child DOX Index

None.

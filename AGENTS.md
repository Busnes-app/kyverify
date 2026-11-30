# KyVerify (Zentri Verify)

## Purpose

**KyVerify** (shipped as **Zentri Verify**) is the MV3 browser extension for Chrome, Edge, and desktop Firefox that verifies KyDrive, KyPost, KyMessages, and KyNotes web app releases against signed, Sigsum-logged manifests. Firefox for Android is never supported.

## Ownership

- Manifest verification, RFC 8785 JCS canonicalization, `hybridsig` (ML-DSA-65 + Ed25519), Sigsum v2 offline proofs, CSP base-policy enforcement, HPKE report sealing, and boundary/verdict logic: `src/core/`, `src/config/`, `src/protocol/`.
- MV3 background verifier (Chrome/Edge DNR, Firefox `filterResponseData` + blocking `onHeadersReceived`, SW/cache clearing, notifications, reporting) and isolated-world content bridge: `src/background/`, `src/content/`.
- Extension UI pages (pop-up, mismatch report page, settings): `src/ui/`.
- Browser manifests and managed policy schema: `manifests/`.
- Reproducible build, deterministic zip/icon generators, store package comparison, and test runner: `scripts/`.
- Design spec and contracts: `docs/`.

## Local Contracts

- Display name is **Zentri Verify** in all user-facing copy and store metadata; repo, package, and code identifiers stay `kyverify`.
- Never commit or generate production release-signing keys, Sigsum log keys, or `reports.zentri.me` private keys. Production public pins in `src/config/pins.ts` are populated by the owner at release time; automated tests use explicitly marked test-only keys in `tests/fixtures/test-keys.ts`.
- Extension manifests must declare no `web_accessible_resources`, no `externally_connectable`, no `gecko_android`, and a strict `extension_pages` CSP with no `unsafe-inline`, `unsafe-eval`, or remote code.
- Any new browser permission or host permission requires owner approval and must be documented in `docs/permissions.md`.
- Managed configuration keys must match `docs/specs/2026-11-29-kyverify-design.md` §5 and `manifests/managed_schema.json`; `zentri_reports` may only disable Zentri reporting (`"off"`) and never force it on.

## Work Guidance

- Keep runtime dependencies minimal and pinned to exact versions in `package.json` and `package-lock.json`; install with `npm ci --ignore-scripts`.
- Validate all untrusted data at boundaries (`src/core/` pure functions); never use `eval`, `new Function`, or `innerHTML` with untrusted input.
- Every security property must have a test that fails if its defence is removed.

## Verification

- `npm run lint` — ESLint across `src/`, `tests/`, and `scripts/`.
- `npm run typecheck` — strict `tsc --noEmit`.
- `npm run build` — reproducible Chrome, Edge, and Firefox MV3 builds plus `SHA256SUMS`.
- `npm test` — unit and security property suite (`tests/unit/`).
- `npm run verify:reproducible` — proves two independent clean builds are byte-identical.
- `npm run test:browser` — headless Chromium MV3 extension and DNR enforcement test (`tests/browser/chrome-extension.test.mjs`).

## Child DOX Index

None.

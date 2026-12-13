# KyVerify

Shipped as **Krotri Verify**. KyVerify is the repo and technical name.

KyVerify is a browser extension for Chrome, desktop Firefox, and Edge. It verifies any Ky install, the hosted Krotri service and self-hosted installs alike. It does three things:

- It checks that the page code served by the KyDrive, KyPost, KyMessages, and KyNotes web apps matches a signed, publicly logged release (Phase 1, implemented here).
- It carries the end-to-end encryption those web apps use, and keeps keys away from server pages (later phase).
- On Enterprise installs, it makes and uses the Key Steward key, and signs the "require KyVerify" policy (later phase).

On Chrome and Edge, Krotri Verify checks scripts, but not HTML and CSS. Desktop Firefox checks HTML, CSS, scripts, fonts, and wasm. Firefox for Android is not supported.

## Development and verification

Requires Node `24.22.3` (see `package.json`).

```bash
npm ci --ignore-scripts
npm run lint
npm run typecheck
npm run build
npm test
npm run verify:reproducible
```

## Documentation

- Design spec (approved 29 Nov 2026): [`docs/specs/2026-11-29-kyverify-design.md`](docs/specs/2026-11-29-kyverify-design.md)
- Web app notice and detection contract: [`docs/notice-contract.md`](docs/notice-contract.md)
- Enterprise managed configuration: [`docs/managed-policy.md`](docs/managed-policy.md)
- Browser permissions justification: [`docs/permissions.md`](docs/permissions.md)
- The §11 gates and the test that proves each one, per browser: [`docs/gates.md`](docs/gates.md)
- Release signing, the Sigsum log, the release feed and the log monitor: [`docs/release-signing.md`](docs/release-signing.md)
- Graphical manifest comparison and Linux console signing, encrypted USB setup and the offline release-key ceremony in [`docs/runbooks/release-key-ceremony.md`](docs/runbooks/release-key-ceremony.md)
- The opt-in report endpoint (reports.krotri.app) and how the owner deploys it: [`docs/runbooks/report-endpoint.md`](docs/runbooks/report-endpoint.md)
- Reproducible builds and store comparison: [`docs/reproducible-builds.md`](docs/reproducible-builds.md)

## License

MIT. See [LICENSE](LICENSE).

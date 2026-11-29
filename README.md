# KyVerify

Shipped as **Zentri Verify**. KyVerify is the repo and technical name.

KyVerify is a browser extension for Chrome, Firefox and Edge. It verifies any Ky install, the
hosted Zentri service and self-hosted installs alike. It does three things:

- It checks that the page code served by the KyDrive, KyPost, KyMessages and KyNotes web
  apps matches a signed, publicly logged release.
- It carries the end-to-end encryption those web apps use, and keeps the keys away from
  server pages.
- On Enterprise installs, it makes and uses the Key Steward key, and signs the
  "require KyVerify" policy.

On Chrome and Edge, KyVerify checks scripts, but not HTML and CSS. Firefox lets it check all
three.

KyVerify is meant to be small and auditable. It changes rarely, and every update is reviewed.
It holds no password-manager code. That is a separate extension, the KyVault extension.

Nothing is built yet. The design, approved by the owner on 29 Nov 2026, is in
[`docs/specs/2026-11-29-kyverify-design.md`](docs/specs/2026-11-29-kyverify-design.md).

## License

MIT. See [LICENSE](LICENSE).

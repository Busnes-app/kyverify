# Zentri Guard

Zentri Guard is a browser extension for Chrome, Firefox and Edge. It does three things:

- It checks that the page code served by the KyDrive, KyPost, KyMessages and KyNotes web
  apps matches a signed, published release.
- It carries the end-to-end encryption those web apps use, and keeps the keys away from
  server pages.
- On Enterprise installs, it makes and uses the Key Steward key.

Guard is meant to be small and auditable. It changes rarely, and every update is reviewed.
It holds no password-manager code. That is a separate extension, Zentri Passwords.

Nothing is built yet. The design is in [`docs/specs/`](docs/specs/).

## License

The owner has not chosen a license yet. See [LICENSE](LICENSE).

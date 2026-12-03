# Runbook: the report endpoint, reports.krotri.app

**Who:** the owner. **Nothing here has been done:** no host, DNS record, key or deploy
credential exists. The service code is `reports/` (`kyverify-reports`, Go standard library
only). The design is spec §3, "Mismatch reports", and §10 item 8. Every place a real key
goes is marked **REAL KEY GOES HERE**.

## What the service does

- `POST /v1/report` takes only `Content-Type: application/json` from a non-web origin
  (the extension's background sends exactly that); a web page's cross-site `text/plain`
  post gets 415, a web `Origin` 403, so no page can spend a visitor's quota. It takes a
  report sealed with HPKE (X25519, HKDF-SHA256, AES-256-GCM,
  info `kyverify-report/1`, associated data `kyverify-report/1:<key_id>`) to one of its
  keys. A sealed body over 8 KiB gets 413, and a payload over 4 KiB, a payload with fields
  other than the §3 ones, a path with a query or fragment, or a full browser version gets
  400.
- Every well-formed report gets the same `202` and an empty body. It is stored only if:
  - it names a release in the feed and its expected hashes are that release's;
  - its `report_id` wasn't seen in the last 24 hours;
  - its sender is under the limit (`-per-ip-day`, default 20).

  Otherwise it is dropped silently, so the endpoint is no oracle (§9).
- **No IP addresses are kept.** The service writes no access log. The rate limiter keys
  each sender by an HMAC of its IP under a random key that lives only in memory and is
  replaced every 24 hours. When it is replaced, the day's count of distinct senders per
  release and path is written (`senders-*.json`); the hashes are not.
- Reports are kept 90 days (`reports-YYYY-MM-DD.jsonl`, the day only, no time). After
  that, only counts per app, release and kind remain (`aggregate.json`).
- A report has no authority. Nothing is revoked or shown to users because of one. A human
  triages and acts only on a mismatch Zentri reproduces (§3).

## 1. A host of its own

The endpoint must share nothing with the app servers: not hosts, deploy credentials,
databases or secrets (§3). Use a small VM in its own project or account, with its own SSH
key, reachable by HTTPS only. No app server, CI runner or app deploy key gets access to it.

## 2. Make the report keys (on the report host)

Two keys: a primary and a backup, both pinned in the extension. **REAL KEY GOES HERE.**

```bash
cd kyverify/reports && CGO_ENABLED=0 go build -trimpath -o kyverify-reports .
sudo install -m 0755 kyverify-reports /usr/local/bin/kyverify-reports
sudo useradd --system --home-dir /var/lib/kyverify-reports --shell /usr/sbin/nologin kyverify-reports
sudo install -d -m 0700 -o kyverify-reports /etc/kyverify-reports /var/lib/kyverify-reports /var/lib/kyverify-reports/data
sudo -u kyverify-reports ./kyverify-reports keygen -id report-2026-1 -out /etc/kyverify-reports/report-2026-1.json
sudo -u kyverify-reports ./kyverify-reports keygen -id report-2026-2 -out /etc/kyverify-reports/report-2026-2.json
```

Each prints `{ keyId, publicKeyBase64 }`. Put both into `DEFAULT_REPORT_ENDPOINT_PINS` in
`src/config/pins.ts` (`primaryKey`, `backupKey`), in a reviewed pull request. Keep an
encrypted offline copy of the backup key only. The private keys never leave the host
otherwise. Until the pins are set, the extension sends nothing to Zentri.

## 3. TLS, DNS and the Firefox SPKI pin

Point `reports.krotri.app` at the host. Terminate TLS in Caddy, with **no `log`
directive** (Caddy keeps no access log without one), and pass the client IP in a header:

```text
reports.krotri.app {
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Client-IP {remote_host}
    }
}
```

Firefox also checks the server's SPKI against pins (§3). Take the pin from the key on the
host itself, never from a network response ([`docs/permissions.md`](../permissions.md)).
On the report host, for the certificate Caddy stores and for the backup key you plan to
rotate to:

```bash
sudo openssl x509 -in /var/lib/caddy/.local/share/caddy/certificates/*/reports.krotri.app/reports.krotri.app.crt -pubkey -noout \
  | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64
```

Put the values in `spkiSha256Pins` in `src/config/pins.ts` (**REAL KEY GOES HERE**). Pin a
backup key you control (configure Caddy to reuse it on renewal), or a certificate rotation
breaks Firefox reporting until an update.

## 4. The release feed on the host

The endpoint drops reports that name no published release. It reads a checkout of
`Busnes-app/kyverify-releases`, refreshed by a timer:

```bash
sudo -u kyverify-reports git clone https://github.com/Busnes-app/kyverify-releases /var/lib/kyverify-reports/feed
# /etc/systemd/system/kyverify-feed-sync.service: ExecStart=/usr/bin/git -C /var/lib/kyverify-reports/feed pull --ff-only
# /etc/systemd/system/kyverify-feed-sync.timer:   OnCalendar=*:0/10
```

## 5. Run it

`/etc/systemd/system/kyverify-reports.service`:

```ini
[Service]
User=kyverify-reports
ExecStart=/usr/local/bin/kyverify-reports serve \
  -key /etc/kyverify-reports/report-2026-1.json -key /etc/kyverify-reports/report-2026-2.json \
  -data /var/lib/kyverify-reports/data -feed /var/lib/kyverify-reports/feed \
  -listen 127.0.0.1:8080 -ip-header X-Client-IP
StandardOutput=null
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/kyverify-reports/data
ReadOnlyPaths=/etc/kyverify-reports /var/lib/kyverify-reports/feed

[Install]
WantedBy=multi-user.target
```

`serve` creates `-data` (mode 0700) and refuses to start if it can't write there. It logs
only storage and maintenance errors, to stderr, with no client details. Maintenance runs
hourly: it replaces an IP key older than 24 hours even with no traffic, and applies
retention, which can be interrupted safely (`aggregate.json` records which files it has
counted). A report whose write fails isn't counted, so its retry is stored. Check it:
`curl -si -X POST -H 'Content-Type: application/json' https://reports.krotri.app/v1/report -d '{}'` must answer `400`.

## 6. Triage

Read `reports-*.jsonl` and `senders-*.json` on the host. Count distinct senders, not
reports: one sender looks like one sender. Act only on a mismatch you reproduce, by
fetching the file from the origin from more than one network, or with the self-hosted
install's operator (§3).

## Unproven

- The deployment above. It has not run anywhere. The service is tested against reports
  sealed by the extension's own code (`reports/reports_test.go`), not against a live host.
- Whether the extension's Firefox SPKI check sees the certificate before the body is sent
  (§3 says it doesn't; the HPKE seal is the real pin).

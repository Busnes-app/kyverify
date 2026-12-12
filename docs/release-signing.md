# Release signing, the log, the feed and the monitor

This is how a Ky web app release becomes something Krotri Verify accepts (design spec §1,
§10 item 2). The tool is `release/` (`kyverify-release`, Go, built on ky-primitives
`hybridsig` and sigsum-go). The owner's one-time key setup is
[`runbooks/release-key-ceremony.md`](runbooks/release-key-ceremony.md).

```text
app CI ──manifest──┐
                   ├─ check (same release?) ─▶ offline: sign ─▶ online: submit (Sigsum)
rebuild ─manifest──┘                                                     │
                                       envelope with log proof ◀─────────┘
                                                 │
                 ┌───────────────────────────────┼──────────────────────────────┐
                 ▼                               ▼                              ▼
      GitHub release asset          release feed (publish)          /.well-known/kyverify/<app>.json
                                                 │
                                    log monitor (hourly): every release-key leaf
                                    must be a release in the feed
```

## For app workers: the manifest and the CI step

Each app's release build writes one manifest, `kyverify-manifest.json`. The format is
spec §1, "The manifest":

```json
{
  "type": "kyverify-release/1",
  "app": "kydrive-web",
  "version": "2026.12.1",
  "channel": "stable",
  "sequence": 42,
  "min_sequence": 39,
  "source": {"repo": "Busnes-app/kydrive-server", "commit": "<40 lowercase hex>"},
  "documents": {"/index.html": "sha384-<base64>"},
  "files": {"/assets/index-3f9a.js": "sha384-<base64>", "/assets/index-77d0.css": "sha384-<base64>"},
  "csp": "default-src 'none'; script-src 'sha384-<the .js hash>'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'; form-action 'self'",
  "created": "2026-12-01T10:00:00Z"
}
```

The rules both the signer and the extension enforce:

- `app` is one of `kydrive-web`, `kypost-web`, `kymessages-web`, `kynotes-web`;
  `channel` is `stable` or `beta`.
- `sequence` rises by exactly one per app and channel. `min_sequence` (1 to `sequence`) is
  the oldest release still allowed, and never goes down. Both are plain integers.
- `documents` lists every static HTML entry (1 to 64); `files` lists every script, module,
  style, font and wasm file (1 to 512). Each by absolute path (no `?`, `#`, `\`, `.` or
  `..` segments) and the SHA-384 of the exact bytes served, uncompressed, in SRI form.
- Every string is printable ASCII. The signer refuses anything else, so Go and the
  browser cannot disagree about the canonical bytes.
- `csp` is the exact policy the app runs under. The extension (`src/core/csp.ts`) refuses
  one looser than its base policy: `default-src 'none'`, `object-src 'none'`,
  `base-uri 'none'`, `worker-src 'none'`, `frame-ancestors 'self'` (or `'none'`),
  `form-action 'self'` (or `'none'`); no `unsafe-inline`, `unsafe-eval` or
  `wasm-unsafe-eval`; `script-src` holds hashes only, and exactly the hashes of the listed
  `.js` and `.mjs` files. The signer does not check the CSP, so test it against the
  extension's checker before a release.
- `created` is RFC 3339 UTC. `version` matches `[A-Za-z0-9._+-]{1,64}`.
- No other fields. What is signed is the RFC 8785 canonical form, so key order and
  whitespace in the file do not matter.

**The CI step every app adds** (spec §10 item 1). Build the release twice, the second time
on a separate runner from a clean checkout of the same commit, write the manifest from each
build, and require them to be the same release:

```bash
go run github.com/Busnes-app/kyverify/release@<kyverify commit> check \
  -manifest build-a/kyverify-manifest.json \
  -rebuilt build-b/kyverify-manifest.json
```

`check` exits non-zero on a schema error or any difference. Then attach
`kyverify-manifest.json` to the tagged GitHub release. CI never signs: it has no key.

## For the releaser: sign, log, publish

1. **Independent rebuild.** Someone other than CI rebuilds the tag and makes their own
   manifest. The signer signs only if it matches CI's (spec §1): a compromised CI runner
   can't get its build signed.
2. **Sign, offline.** Copy the manifests to TRANSFER as `ci-manifest.json` and
   `rebuilt-manifest.json`. Optionally compare them with `kyverify-release gui` on the
   preparation host. Keep the key drives disconnected there. Follow the
   [console procedure](runbooks/release-key-ceremony.md#6-sign-each-release) on a
   clean offline boot with the verified signer. Substitute the actual mount paths.

   ```bash
   ~/kyverify-release terminal sign /media/key-a /media/transfer
   ```

   Check the release and key on the console before approving. For a stable Drive
   release at sequence 42 this writes `kydrive-web-stable-42.signed.json` (manifest,
   hybridsig under the domain `kyverify-release-v1`) and `kydrive-web-stable-42.req`
   (the Sigsum add-leaf request, signed by the key's Ed25519 half). It never overwrites
   a file. The standalone `sign` and `keygen` commands are retired.
3. **Log, online.** Carry only those two files back, then:

   ```bash
   kyverify-release submit -signed kydrive-web-stable-42.signed.json -req kydrive-web-stable-42.req \
     -release-pub release/trust/release.pub -policy release/trust/sigsum.policy \
     -out kydrive-web-42.json
   ```

   It submits to the policy's logs, waits for a tree head cosigned to the witness quorum,
   and writes the envelope `{manifest, signatures, log_proof}` only once it verifies. A log
   that wants a rate-limit token takes `-token-domain` and `-token-key` (an OpenSSH Ed25519
   key with its public half in DNS; never the release key).
4. **Publish** the envelope in all three places (spec §1):
   - as an asset on the app's tagged GitHub release;
   - in the release feed:

     ```bash
     kyverify-release publish -feed ../kyverify-releases \
       -release-pub release/trust/release.pub -policy release/trust/sigsum.policy kydrive-web-42.json
     ```

     It refuses a sequence that isn't the next one, a `min_sequence` that goes down, and a
     different envelope for a sequence already published. Publishing the same envelope
     again finishes an interrupted publish. Commit and push the feed;
   - at `/.well-known/kyverify/<app>.json` on each app server, for installs without
     egress. Serve `releases/<app>/<channel>.json` from the feed there.

`kyverify-release verify` checks any envelope the way the extension does (bar the CSP and
the rollback floor).

## The release feed

A public repository, `Busnes-app/kyverify-releases`, separate from every app server. The
extension reads `RELEASE_FEED_BASE_URL/<app>/<channel>.json` (`src/config/pins.ts`).

```text
releases/<app>/<channel>.json             what the extension accepts now: the releases at or
                                          above the newest min_sequence, newest first, as many
                                          as fit in 512 KiB (the most the extension reads)
releases/<app>/<channel>/<sequence>.json  every envelope ever published (the monitor's list)
```

The transport is never trusted: the extension verifies every envelope it reads.

## The log monitor

`.github/workflows/release-log-monitor.yml` runs hourly once the owner sets the repository
variable `KYVERIFY_LOG_MONITOR=on`. It runs:

```bash
kyverify-release monitor -release-pub release/trust/release.pub \
  -policy release/trust/sigsum.policy -feed ../kyverify-releases -state monitor-state.json
```

For every log in the policy it:

- takes the current tree head and requires the witness quorum's cosignatures, made within
  the last 12 hours (a log that stalls the monitor on an old head could hide every later
  leaf);
- proves it consistent with where the last run stopped (a log that shrinks or forks fails);
- reads every new leaf, proving each batch is exactly the log's leaves at those indices;
- for each leaf signed by a release key, requires its checksum to be a release in the feed.

A leaf with no published release exits 2 and prints `ALARM`: the release key signed
something nobody published. Any log error also fails the run, and so does a policy log
with no URL (the monitor must watch every log the extension trusts; `pins` refuses such a
policy too). A failed run is the alarm; GitHub notifies on failed scheduled runs. The state
only advances after a clean run, so an alarm repeats until someone acts.

**Silence is an alarm too.** GitHub disables a public repository's schedules after 60 days
without activity, and then nothing runs and nothing fails. So each clean run pings a
dead-man's switch (`KYVERIFY_MONITOR_HEARTBEAT_URL`, a repository secret) that alerts the
owner when pings stop. Without the secret the run fails.

## Not built yet

- **Key rotation and the 2-of-3 threshold** (spec §1). The extension verifies a chained
  rotation statement; the tool can't yet sign one. Until it can, a new key ships only as a
  KyVerify update with new pins.
- **Tag check in the monitor.** The monitor compares the log with the feed. That every feed
  entry is a tagged GitHub release is checked by the releaser at publish time, not by the
  monitor.
- **A live Sigsum log.** Submit, verify and monitor are tested against sigsum-go's own
  server code over HTTP with an in-memory log, and the result is checked by the extension's
  verifier (`tests/unit/release-tools-interop.test.ts`). Against a production log they are
  unproven until the owner's first release.

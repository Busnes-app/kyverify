# Runbook: the offline release-key ceremony

**Who:** the owner, alone (owner Q3: one offline key at launch). **When:** once, before the
first signed release; then once per release for signing. **Nothing here has been done.**
No agent creates or holds this key. Every place a real key goes is marked **REAL KEY GOES
HERE**; until then the extension's pins are empty and verify nothing.

What comes out:

| Item | Secret? | Where it lives |
| --- | --- | --- |
| `release.key` (two 32-byte seeds: ML-DSA-65 and Ed25519) | **Yes** | Two encrypted USB drives, offline only |
| `release.pub` (2000-byte hybridsig public key, base64) | No | `release/trust/release.pub`, `src/config/pins.ts` |
| Sigsum policy (log keys, witness keys, quorum) | No | `release/trust/sigsum.policy`, `src/config/pins.ts` |

## What you need

- An offline machine: a laptop booted from a fresh Linux live USB, with Wi-Fi and Bluetooth
  off in firmware and no network cable. It never goes online afterwards.
- Three USB drives: **KEY-A** and **KEY-B** (LUKS-encrypted, each with its own strong
  passphrase, kept in two places), and **TRANSFER** (plain; carries only public files and
  manifests).
- An online machine with Go 1.27 and this repository.

## 1. Build the tool (online), twice

On the online machine, from a reviewed `main` commit:

```bash
git -C kyverify rev-parse HEAD                         # write this commit down
cd kyverify/release
CGO_ENABLED=0 GOFLAGS=-trimpath go build -o kyverify-release .
sha256sum kyverify-release
```

Build it again on a second machine from the same commit and compare the two `sha256sum`
lines. They must match: with `-trimpath`, no cgo and the same `go version`, Go builds are
reproducible (unproven for this tool until you do it). Copy `kyverify-release` to TRANSFER.

## 2. Make the key (offline)

On the offline machine, with KEY-A unlocked and mounted at `/media/key-a`:

```bash
cp /media/transfer/kyverify-release ~/ && sha256sum ~/kyverify-release   # same hash as step 1
~/kyverify-release keygen -out /media/key-a
```

It prints three lines. Write them on paper and keep them with the drives:

```text
key id:           mldsa65+ed25519:<64 hex>
sigsum key:       <64 hex>          # the Ed25519 half: the key Sigsum leaves are signed with
sigsum key hash:  <64 hex>
```

`keygen` writes `release.key` (mode 0600) and `release.pub`, and refuses to overwrite either.
Back up and copy out only the public half:

```bash
cp /media/key-a/release.key /media/key-b/release.key
sha256sum /media/key-a/release.key /media/key-b/release.key    # the two must match
cp /media/key-a/release.pub /media/transfer/release.pub
sync && umount /media/key-a /media/key-b
```

Lock KEY-A and KEY-B. Store them in two separate places. `release.key` never touches
TRANSFER, the online machine, CI, a server or this repository (`.gitignore` refuses
`release.key` as a last guard).

## 3. Choose the Sigsum log and witnesses (online)

**REAL KEY GOES HERE: an owner decision.** The candidate is the Sigsum project's vetted
policy `sigsum-generic-2025-1`: logs `seasalp.glasklar.is` and `ginkgo.tlog.mullvad.net`,
witnesses `witness.glasklar.is`, `witness.mullvad.net` and `tillitis.se/tillitis-witness-1`,
2 of 3 required. Check each key against the operator's own published page before you
pin it. The extension supports exactly one k-of-n witness group, so keep the policy flat.
Write it, in Sigsum's policy format, to `release/trust/sigsum.policy`:

```text
log <log key hex> <log URL>
witness <name> <witness key hex>
...
group quorum-rule 2 <name> <name> <name>
quorum quorum-rule
```

## 4. Pin the keys (online, a reviewed pull request)

```bash
cp /media/transfer/release.pub release/trust/release.pub
cd release
go run . pins -release-pub trust/release.pub -policy trust/sigsum.policy
```

Paste the printed values into `DEFAULT_TRUST_ANCHORS` in `src/config/pins.ts`
(**REAL KEY GOES HERE**). Set `witnessThreshold` to the quorum (2 for the candidate) and
raise `builtinFloors` to each app's current `min_sequence`. Check the key ID in the pull
request against the paper from step 2. A second person reviews the pull request (spec §8):
it changes the pins.

The report endpoint's keys (`reports.krotri.app`) are a separate ceremony:
[`docs/permissions.md`](../permissions.md).

## 5. Create the release feed and turn on the monitor (online)

1. Create the public repository `Busnes-app/kyverify-releases` with an empty `releases/`
   directory. Branch protection on `main`; only the owner pushes.
2. In `Busnes-app/kyverify`, set the repository variable `KYVERIFY_LOG_MONITOR` to `on`
   (Settings › Secrets and variables › Actions › Variables). The hourly
   `release-log-monitor` workflow then runs. Turn on email for failed workflow runs: a
   failure is the alarm.
3. Make silence an alarm too. GitHub disables a public repository's schedules after 60
   days without activity. Create a check on a dead-man's-switch service that expects a
   ping at least every 3 hours and alerts you when pings stop (for example a
   healthchecks.io check; the account is yours). Put its ping URL in the repository secret
   `KYVERIFY_MONITOR_HEARTBEAT_URL`. Every clean run pings it; without the secret every run
   fails. Test it once: `gh workflow disable release-log-monitor`, wait for the alert,
   then `gh workflow enable release-log-monitor`.

## 6. Sign each release

For each app release (see [`../release-signing.md`](../release-signing.md) for the full
flow):

1. Online: copy CI's `kyverify-manifest.json` and your independent rebuild's manifest to
   TRANSFER as `ci-manifest.json` and `rebuilt-manifest.json`. Run
   `kyverify-release check -manifest ci-manifest.json -rebuilt rebuilt-manifest.json`.
2. Offline, with KEY-A unlocked:

   ```bash
   ~/kyverify-release sign -key /media/key-a/release.key \
     -manifest /media/transfer/ci-manifest.json -rebuilt /media/transfer/rebuilt-manifest.json \
     -out /media/transfer/<app>-<sequence>
   umount /media/key-a
   ```

   Read the line it prints (app, channel, sequence, `min_sequence`, commit) and check it
   against the release you mean to sign. Choosing `min_sequence` is your call (owner Q10).
3. Online: `submit`, `verify`, then `publish` to the feed and upload the envelope to the
   GitHub release and the app servers' well-known path.

## If the key is lost or stolen

- **Lost** (both drives): no release can be signed. Run steps 2 to 4 again for a new key and
  ship a KyVerify update with the new pins through the stores. Installed copies accept the
  new key only after they update.
- **Stolen or suspected**: whatever it signs must be logged to verify, so the monitor
  alarms on any release you didn't publish. Ship a KyVerify update that pins a new key,
  raise `min_sequence`, and say so publicly.
- Chained rotation (old key signs the new one, so no update is needed) is in the extension's
  verifier but the tool can't sign a rotation yet. See "Not built yet" in
  [`../release-signing.md`](../release-signing.md).

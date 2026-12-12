# Runbook: the offline release-key ceremony

**Who:** the owner, alone (owner Q3: one offline key at launch). **When:** once before the
first signed release, then once per release for signing. This procedure does not authorize
production signing or a change to the extension’s trust pins.
No agent creates or holds this key. Every place a real key goes is marked **REAL KEY GOES
HERE**; until then the extension's pins are empty and verify nothing.

What comes out:

| Item | Secret? | Where it lives |
| --- | --- | --- |
| `release.key` (two 32-byte seeds: ML-DSA-65 and Ed25519) | **Yes** | Two encrypted USB drives, offline only |
| `release.pub` (2000-byte hybridsig public key, base64) | No | `release/trust/release.pub`, `src/config/pins.ts` |
| Sigsum policy (log keys, witness keys, quorum) | No | `release/trust/sigsum.policy`, `src/config/pins.ts` |

## What you need

- An offline machine: a laptop booted from a fresh nonpersistent Linux amd64 live USB, with Wi-Fi and Bluetooth
  off in firmware and no network cable. It never goes online afterwards.
- Two fresh USB drives for **KEY-A** and **KEY-B**, plus a separate plain **TRANSFER**
  drive for reviewed tools and public files. Never use either key drive for transfer.
  The live boot medium is separate too. Allow ports for two drives and one token at once.
  Remove the token after unlocking.
- Prepare cryptsetup, OpenSSL, libfido2 tools and matching versions of
  systemd-cryptenroll and systemd-cryptsetup with FIDO2 support. Disable all swap
  (including zram), hibernation, networking, session recording and automatic backups.
  Check that `swapon --show` prints nothing.
- Use a trusted local Linux **text console** for all key operations. Terminal
  emulators, SSH and redirected input cannot provide approval. The optional
  Python 3 / PyQt6 comparison window runs only on a separate preparation host
  with public files. Never start it in a key session or trust it for approval.
- Two Yubico Security Key NFC tokens for the optional FIDO2 unlock procedure below.
  Use USB. The hybrid signing key lives on the encrypted drives.
- Two online Linux amd64 build hosts with Go toolchain selection, Python 3 and
  the same reviewed checkout. Keep a trusted copy of the binary hash on paper.

### Verify the live system before connecting either drive

One candidate is [Kubuntu 26.04.1 LTS amd64](https://cdimage.ubuntu.com/kubuntu/releases/26.04/release/).
For `kubuntu-26.04.1-desktop-amd64.iso`, the
[published SHA-256](https://cdimage.ubuntu.com/kubuntu/releases/26.04/release/SHA256SUMS)
is `831e4d4bb85098339ba43d3502cd6619b27e76daf37246a084cd68a6413090b8`.
Authenticate the signed checksum list with the independently verified Ubuntu image
signing key and verify the ISO using [Ubuntu's instructions](https://documentation.ubuntu.com/security/software-integrity/image-verification/).
Stop on a mismatch. The signer hash does not authenticate the operating system.

Rehearse a nonpersistent boot without keys. Check console login as a regular user
and the availability of the disk and token tools. Stage missing packages and their
dependencies in advance from authenticated repositories. Record exact versions
and SHA-256 hashes, verify them offline against a trusted copy of the list and
keep the machine offline. Never connect a signing drive to install software.
The candidate image and physical hardware still require owner testing.

## 1. Build the tool (online), twice

On the online machine, from a reviewed `main` commit:

```bash
git -C kyverify rev-parse HEAD                         # write this commit down
cd kyverify/release
bash build-desktop.sh
```

Build it again on a second machine from the same commit and compare the two `sha256sum`
lines. Stop on any difference. The script requires Go 1.27.4, Linux amd64 v1,
`CGO_ENABLED=0` and `GOEXPERIMENT=nodwarf5,runtimesecret`. A default Go build
lacks the required secret handling and refuses key operations. The binary embeds the desktop source and the vendored
display name. The build hosts use Python to read the vendored title. The offline
console needs neither Python nor Qt. Copy only the verified `kyverify-release`
executable to TRANSFER for this step.

The signer disables core dumps, refuses active non-loopback interfaces and swap,
and clears its seed and file buffers. It tries to lock the private file page.
Go’s experimental `runtime/secret` covers library calls and clears unreachable
heap data during garbage collection. This cannot guarantee immediate erasure of
every copy, including operating system buffers. Power off after the operation.

## Prepare both encrypted drives offline

Do this **before** generating the signing key. Identify each fresh USB drive
by capacity, model and physical removal/reinsertion. Formatting erases the selected
volume. Use ext4 directly inside **LUKS2** with an empty folder writable by the live
user on each volume.

For **each** drive, the owner alone generates a different recovery secret on the
offline console. Run [`openssl rand -hex 32`](https://docs.openssl.org/3.5/man1/openssl-rand/)
once per drive. Stop on any error. Write all 64 hex digits (256 random bits) on
paper and use them unchanged in the LUKS passphrase prompts. Never choose a phrase,
save it to a file, paste it into a command or allow a password manager to remember it.
Seal each record separately from drives and tokens. Each secret can unlock its
drive on its own, even after token enrollment.

To use the two security keys, set each token’s FIDO2 PIN with Yubico Authenticator
offline. Connect only one at a time. Check that `systemd-cryptenroll --fido2-device=list`
recognizes it and that `fido2-token -I /dev/hidrawN` lists `hmac-secret` for its actual
device. Stop if either token lacks support. See the
[systemd enrollment and compatibility notes](https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html).

For each drive, unmount and lock it. Use `lsblk -o NAME,MODEL,SIZE,TRAN,FSTYPE,UUID,MOUNTPOINTS`
to confirm the **outer** crypto_LUKS UUID. Replace `YOUR-LUKS-UUID` before running.
Enroll each token separately on each drive, four enrollments total. Enter passphrases
and PINs only into the system prompts.

```bash
volume=/dev/disk/by-uuid/YOUR-LUKS-UUID
sudo cryptsetup luksDump "$volume" | grep '^Version'  # must show 2
sudo systemd-cryptenroll --fido2-device=auto --fido2-with-client-pin=yes \
  --fido2-with-user-presence=yes "$volume"
```

With the volume locked, test each token separately. Confirm PIN and touch work
without falling back to the disk passphrase. Multiple enrollments may cause extra
prompts. Test the recovery passphrase independently with both tokens unplugged.
Keep all recovery slots. Never reset a token in response to an unlock failure.

```bash
sudo /usr/lib/systemd/systemd-cryptsetup attach verify-test "$volume" - fido2-device=auto
# If the desktop mounted it automatically, unmount the filesystem before detaching.
sudo /usr/lib/systemd/systemd-cryptsetup detach verify-test
```

For actual use, attach with distinct mapping names such as `verify-a` and `verify-b`.
Mount each unlocked ext4 filesystem. Unmount first and detach its mapping
when finished. The signer checks the mounted storage, not which unlock method was used.
A token unlocks the drive for the whole mounted session. It does not approve each signature.

## 2. Make the key (offline)

Start a fresh offline boot for private operations. Use a local text console
(for example Ctrl+Alt+F3), with the graphical session stopped. Copy the tool
into the live user's nonpersistent home. Verify the
hash against the paper record **before** execution. Remove TRANSFER.

```bash
install -m 700 /media/transfer/kyverify-release ~/kyverify-release
sha256sum ~/kyverify-release
```

### Terminal setup

Run as an ordinary user. Substitute your actual folders.
Each terminal action shows the paths and reads the displayed confirmation phrase
directly from the controlling terminal. Press Enter alone to cancel.

1. Unlock and mount both key drives. Run `~/kyverify-release terminal create /media/key-a /media/key-b`
   once. After both copies verify, record the key ID, Sigsum key and Sigsum key hash
   on paper. If backup fails, preserve KEY-A and use
   `~/kyverify-release terminal backup /media/key-a /media/key-b` with an empty
   destination on KEY-B. Do not generate another key.
2. Unmount and lock both. Reopen KEY-B alone and connect TRANSFER. Run
   `~/kyverify-release terminal export /media/key-b /media/transfer`. Check the ID
   against the paper record, unmount, lock and store both drives separately.

The tool writes `release.key` (0600) and `release.pub` on each encrypted drive,
reopens both and compares key IDs. It refuses to replace existing files. Never
carry `release.key` to TRANSFER, an online machine, CI, a server or this repository.
The standalone `keygen` and `sign` commands are retired.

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
   Optionally run `kyverify-release gui` on the preparation host and select the
   public folder. Compare the documents, files and CSP. This step gives no approval.
2. Offline, repeat the fresh boot and executable hash check in step 2. Unlock
   either key drive and mount TRANSFER. Run
   `~/kyverify-release terminal sign /media/key-a /media/transfer` on the local
   Linux text console with your actual folders. Go displays the release line
   before confirmation and repeats it after signing.

   Compare the app, version, channel, source repository,
   full commit, sequence, minimum sequence, digest and key ID against the release
   record and paper fingerprint. Verify the rebuild was independent, the CSP passed
   extension checks and the sequence and rollback floor follow feed policy. Matching
   files alone cannot prove these. Choosing `min_sequence` is your call (owner Q10).
   Type the displayed `SIGN <app>-<channel>-<sequence>` only after those checks.
   After approval, the signer reads both files again
   and refuses a change in the canonical digest or key ID. Carry only
   `<app>-<channel>-<sequence>.signed.json` and the matching `.req` back.
   Unmount and lock the key drive immediately, then power off.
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

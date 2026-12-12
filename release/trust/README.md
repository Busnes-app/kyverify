# Production release trust

**REAL KEYS GO HERE.** This directory holds the public trust the release tool and the
log monitor check against. It is empty until the owner's offline key ceremony
([`docs/runbooks/release-key-ceremony.md`](../../docs/runbooks/release-key-ceremony.md)):

- `release.pub`: the Ky release signer's public key (base64 hybridsig), from `terminal export`.
- `sigsum.policy`: the Sigsum log and witnesses, in Sigsum's policy format, with one
  k-of-n witness group.

Both are public. The private `release.key` never enters this repository or any online
machine. The same values go into `src/config/pins.ts` (`kyverify-release pins` prints
them). Tests use the TEST-ONLY keys in `release/testdata/` and
`tests/fixtures/test-keys.ts`.

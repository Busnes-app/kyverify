# §11 gates: where each one is proven

The design spec (§11) lists the gates Krotri Verify must pass on a browser before it says
"verified" there. Each gate is a CI test that fails when its defence is removed. This page
records which test proves each gate, on which browser, and what is still unproven. Phase 3
gates (steward, signed policy) are not built yet.

Browsers in CI: **Chromium** (Playwright's build, `npm run test:browser`) and **desktop
Firefox** (the runner's Firefox through geckodriver, `npm run test:browser:firefox`).
**Edge is unproven**: it runs the same Chromium extension code, but no Edge run is in CI.

| Gate (§11) | Test | Chromium | Firefox |
| --- | --- | --- | --- |
| **Substituted page:** the spike's 16 hostile code kinds on an enrolled origin; none runs or reaches the extension, and the tab goes red | `chrome-extension.test.mjs` step B2b: external, dependent, module, dynamically inserted and inline scripts; `eval`, `Function`, string `setTimeout`, `AsyncFunction`; dynamic `import()`; streamed and byte-buffer wasm and wasm imports; blob and plain workers; a second realm (an `about:blank` iframe). Each kind must also run on an unenrolled control origin, so removing the defence fails the test. | Pass | Worker and unlisted script only (`firefox-extension.test.mjs`); the full matrix is unproven there |
| **Changed, missing and extra files** | Browser: a changed listed script (Chromium); a changed document, script, style, font and wasm (Firefox); an unlisted script. Unit: changed hash, unlisted path, missing manifest, bad signature, missing Sigsum proof, too few cosignatures, below the floor (`manifest-verify.test.ts`, `sigsum.test.ts`, `controller.test.ts`) | Pass | Pass |
| **Service worker and cache:** a worker registered before enrolment; a cached document from before the rules; back-forward | `chrome-extension.test.mjs`: a pre-enrolment page installs a worker that serves its own page (proven live first) and is cached for an hour. After enrolment the worker is gone, no registration is left, and the cached page is not served. A red document that comes back through history is not green and gets no handshake. Unit: bfcache restore paths in `controller.test.ts` | Pass (Chromium reloaded instead of restoring from bfcache in every run; a true bfcache restore is covered only by unit tests) | Unit tests only |
| **Firefox:** the filter fires on every enrolled response type, including workers and wasm | `firefox-extension.test.mjs`: changed document, script, style, font and wasm bytes are each caught by `filterResponseData` (hash-mismatch record, red badge, no verified port). Workers never load: `worker-src 'none'` refuses them before any request, and the tab goes red | n/a | Pass |
| **Boundary:** messages from a subframe, another origin, a navigated document or a forged `event.source`, and over-size or malformed messages, are refused | `boundary.test.ts`, `controller.test.ts` (a subframe may report a violation but never handshake); both browser tests run the real handshake and port | Pass | Pass |
| **Reports** | `report.test.ts`, `controller.test.ts`, `settings.test.ts` | Unit | Unit |
| **Reproducibility:** two clean builds on different hosts give identical packages; a store package matches its tag | CI `reproducible-build` (x64 and arm64 runners) and `reproducible-compare`; `npm run verify:reproducible`; `compareStoreZipBuffers` in `build-manifests.test.ts` | Pass | Pass |
| **Key store (design §6):** keys never leave the key worker; per-(origin, account) separation; the unlock passphrase | `chrome-keys.test.mjs`, `firefox-keys.test.mjs`: all five kinds (hybridsig, X-Wing, age, OpenPGP v6, Olm) generate in the worker; no reply carries any part of a private key (each is recovered from IndexedDB and searched for); a content script's and an extension page's key requests create nothing; another origin or account gets `not-found`; with a passphrase set, the device key alone opens no key, lock (on Chrome, closing the offscreen document) refuses use, a wrong passphrase is refused. Unit: `keystore.test.ts` (AAD binding, zeroing, policy), `keys-wasm.test.ts` (Argon2id and wrap vectors from OpenSSL) | Pass | Pass |
| **KyDrive device link (design §6):** KyVerify links as its own device; its keys stay in the worker; the page sees nothing; only the background drives the relay | `chrome-kydrive.test.mjs` (through the link page), `firefox-kydrive.test.mjs` (the same steps as the link page sends them), against a fake KyDrive that checks the session and CSRF token on the approval, PKCE and its own origin on the token exchange, KyDrive's origin rule, no cookie and a P-256 device signature (node:crypto, fresh nonce) on every vault request. A new account links and enrolls; the recovery key is shown once; the page's own JavaScript records no request; the stored `kydrive` record holds the only copy of the sealed keys, and no reply carries it or the device token; the page-held device and the page's key are removed; with the store locked the step answers `locked` and the link page asks for the passphrase; the recovery key opens the account on a second link; an extension page's relay request is refused. Unit: `kydrive-wasm.test.ts` (KyDrive's real wasm: signatures checked against KyDrive's wire format, reopen from the store, recovery restore, a wrong recovery key or a locked store stores nothing, per-(origin, account)), `kydrive-link.test.ts` (an unverified tab sends nothing; step-up; a wrong state or redirect makes no device; a navigation ends the link; the relay's path, header and sender checks) | Pass | Pass |
| **Reproducible wasm** | CI `wasm` on x64 and arm64: each build from `wasm/pins` must equal `wasm/SHA256SUMS`; `npm run build` refuses any other bytes | Pass | Pass |
| **Steward, signed policy** | Phase 3, not built | — | — |

## What the gates found (fixed in the same change)

- **Second realm stayed green (Chromium).** An `eval` inside a same-origin `about:blank`
  iframe was refused, but the violation fired in the iframe, where no content script ran.
  The bridge now runs in every frame of an enrolled origin, and on Chrome in the
  `about:blank` frames it creates (`matchOriginAsFallback`). A subframe only reports, and
  the report is charged to the tab's top document. Only the top frame can handshake.
- **A changed listed script stayed green (Chromium).** The browser refuses the bytes (the
  integrity check fails), but that is not a CSP violation, so nothing reported it. The
  bridge now reports a same-origin script with an `integrity` attribute that fails to load,
  as a `hash-mismatch`. A listed script that fails for a network reason also turns the tab
  red: the user reloads.
- **No Firefox page could ever handshake.** A Firefox content script sees page objects
  through Xray wrappers, whose prototype isn't the content script's `Object.prototype`, so
  every hello and every port request failed the plain-object check. The bridge now
  structured-clones page data into its own realm first.
- **Firefox `documentId`.** Newer Firefox sends a browser `documentId` on content-script
  senders and on subresource requests. Firefox verdicts are keyed by the main-frame request,
  so the sender's ID matched nothing ("unknown document"), and a changed stylesheet, font or
  wasm that arrived after the handshake was recorded against the wrong document and never
  turned the tab red. Both now bind to the tab's active document.

## Unproven

- Edge, on any gate.
- The KyDrive link against a real kydrive-server: the gates use a fake that mirrors its rules
  (cited in `tests/browser/kydrive-fake.mjs`). KyDrive's own vault wasm is the real one.
- KyDrive refuses a vault-browser device's own unlink (`DELETE /api/devices/self`), so
  "remove from this browser" deletes KyVerify's keys and asks the user to remove the device
  in KyDrive's Devices page.
- Firefox keeps the unlock only while its background page is alive. When Firefox suspends
  an idle background page, the worker goes with it, and the next key use asks again.
- The full 16-kind matrix on Firefox (its body hashing covers the files; the in-page
  vectors weren't run there).
- A true bfcache restore in Chromium: every run reloaded the page instead.
- Whether `modifyHeaders` applies to HTTP cache hits on its own: enrolment clears the cache,
  and the test proves the combination, not the rule alone.
- Firefox for Android is never supported (owner Q7).

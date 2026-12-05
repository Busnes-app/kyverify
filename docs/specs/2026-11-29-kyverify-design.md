# KyVerify, design

Date: 2026-11-29. **Status: approved by the owner, 29 Nov 2026.** Nothing here is built.

KyVerify is a browser extension for Chrome, Firefox and Edge. It verifies any Ky install, the
hosted Zentri service and self-hosted installs alike. It does three things for the KyDrive,
KyPost, KyMessages and KyNotes web apps:

1. **Verifies page code.** The code a web app's page runs must match a signed, published
   release.
2. **Carries the end-to-end crypto** those web apps use, and keeps the keys out of server pages.
3. **Holds the Enterprise Key Steward**: it makes the key, and it uses it, under the merged
   Key Steward design.

KyVerify is one of two Ky extensions. The **KyVault extension** is separate: a rebranded
Bitwarden fork for KyVault, built later. The two never merge, and KyVerify never holds
password-manager code. KyVerify stays small, changes rarely, and every update is reviewed (§8).

The merged specs call KyVerify "the Ky browser extension", "the extension" or "Zentri Guard".
All of these mean KyVerify. **Zentri Verify** is its display name in the stores and in all
user-facing copy (owner, 29 Nov); the repo and technical name stay `kyverify` and KyVerify. In
this spec, "Zentri" means the hosted service and the company that runs it, including its report
endpoint (§3).

References. A prefix names the repo:

| Prefix | Repo, branch, head |
| --- | --- |
| `kyid:` | KyIdentity-server `master` `4dc397a` |
| `kydrive:` | kydrive-server `master` `5ca5e0e` |

"Unproven" marks a claim this note did not check in code or by running it.

## Decided (owner, 29 Nov)

| Q | Answer | Where it lands |
| --- | --- | --- |
| 1. Licence | **MIT**, the same as the rest of the suite. | `LICENSE` |
| 2. Transparency log | **Sigsum.** | §1 |
| 3. Release key custody | One offline release key, held by the owner at launch. A 2-of-3 threshold comes later. | §1 |
| 4. Plaintext to verified server pages | **Every browser**, once that browser's script gates pass. The product copy states the Chrome and Edge limit: scripts are checked, but HTML and CSS are not. | §4, §6 |
| 5. Keys a page held before KyVerify | KyVerify links as a new device and offers to remove the page-held device. It never imports page-held keys. | §6 |
| 6. "Require KyVerify" against a hostile server | **Full enforcement at launch.** Members' clients (KyVerify and the native apps) refuse to wrap keys to browser devices that aren't KyVerify. The policy is signed by the Enterprise steward key, so a server can't forge or drop it. This changes the Key Steward statement format; the steward spec is amended to match. | §5 |
| 7. Firefox for Android | **Never.** Mobile uses the native apps, which are the verified path. | §7 |
| 8. Unlock passphrase | Optional. Enterprise policy can require it. | §6 |
| 9. Mismatch reports | Local and exportable; sent to the Enterprise admin endpoint when managed config sets one; **and an opt-in option, off by default, to send a minimal report to Zentri** at a report endpoint separate from every app server. Only for official Ky release manifests. Enterprise managed config can force the Zentri option off. (Changed by the owner, 29 Nov; it replaced "never sent to Zentri".) | §3 |
| 10. How long an old release stays valid | The signer sets `min_sequence` by hand at each release. | §1 |
| 11. Name | **KyVerify**, Ky-branded like KyAuth, because it verifies any Ky install, self-hosted included. ("KyGuard" is taken.) The shipped display name is **Zentri Verify**; the repo and technical name stay `kyverify`/KyVerify. The password extension is the **KyVault extension**. One extension ID per store, pinned in the managed policy docs. | throughout |

## Earlier owner decisions this design follows (28–29 Nov 2026)

- **KyVerify's job:** verify page code, carry the web crypto, and generate and use the Key
  Steward (`kyid:docs/superpowers/specs/2026-11-28-key-steward-design.md`). KyVerify writes the
  steward access-log entry to KyIdentity before any re-wrap (steward spec §9, "Order").
- **KyVerify is optional by default.** This replaces the 28 Nov rule that encrypted content
  opens only with the extension (kydrive decisions D13; steward spec "Web trust"). Both are
  amended in their own repos.
  - **Without KyVerify:** the web apps still open encrypted content. They show a clear,
    persistent notice that the code is not verified (§4).
  - **With KyVerify:** the notice turns to verified.
  - **Enterprise policy:** an org setting can **require** KyVerify (§5).
  - **Steward use always requires KyVerify.** The steward exists only on Enterprise.
  - Why: closing the gap matters, but making KyVerify mandatory for everyone causes churn.
    Proton and Tuta don't verify their web code at all.

## Prior art, and what we borrow

| Project | What it does | What KyVerify borrows | Where KyVerify differs |
| --- | --- | --- | --- |
| **Meta Code Verify** (WhatsApp Web, Messenger, Instagram, Facebook; open source) | Checks that the scripts on the page match a manifest whose root hash a third party publishes (Cloudflare). A toolbar icon shows the result: green, orange or red. | The **toolbar icon is the verdict**: the page can't draw it. A manifest of every script hash. Publishing through a party independent of the app server. | Code Verify reports and does not block. KyVerify **blocks** non-manifest scripts and refuses key operations. Code Verify trusts one CDN. KyVerify checks a signature plus a public log. |
| **WEBCAT**, Freedom of the Press Foundation (SecureDrop) | Enrolled sites publish signed manifests that cover every file and the CSP. Signers and enrolment go into a transparency log (Sigstore at first, Sigsum in later work: unproven here). A browser extension checks every response before the page gets it. Enrolment changes have a cool-down. | **The CSP is part of the signed manifest.** A manifest covers **every executable file**. Signatures must appear in a **public transparency log**, with an offline-checkable inclusion proof. Checking the response **before it runs**. | WEBCAT's checking runs on Firefox (it needs `filterResponseData`). KyVerify adds a Chrome and Edge path that enforces hashes through CSP (§3). KyVerify's signers are fixed in the extension, not chosen per site. |
| **Chrome Isolated Web Apps** and signed web bundles | The app ships as a signed web bundle. The signing key derives its origin (`isolated-app://…`), and a strict CSP is required. Enterprise policy installs it on managed devices. | **No remote code**, a strict CSP with no `unsafe-inline` or `unsafe-eval`, and **admin force-install through enterprise policy** as the path to an enforced guarantee. | IWAs need a separate origin and install, and they run on ChromeOS and desktop Chrome only. KyVerify keeps the apps' ordinary HTTPS origins and works on Firefox too. |

To watch: browser vendors have proposed native web code transparency built on SRI and the
`Integrity-Policy` header (for example WAICT). If a browser ships it, KyVerify's Chrome path
(§3) could lean on it. Its status is unproven here.

## 1. Release signing

### The manifest

Each web app's release build writes one manifest. A **release** is one build of one app on
one channel:

```json
{
  "type": "kyverify-release/1",
  "app": "kydrive-web",
  "version": "2026.12.1",
  "channel": "stable",
  "sequence": 42,
  "min_sequence": 39,
  "source": {"repo": "Busnes-app/kydrive-server", "commit": "<40-hex>"},
  "documents": {"/index.html": "sha384-…"},
  "files": {
    "/assets/index-3f9a.js": "sha384-…",
    "/assets/vendor-81c2.js": "sha384-…",
    "/assets/index-77d0.css": "sha384-…"
  },
  "csp": "default-src 'none'; script-src 'sha384-…' 'sha384-…'; style-src 'self'; …",
  "created": "2026-12-01T10:00:00Z"
}
```

- **Every executable or rendering file is listed:** each script, module, style, font,
  wasm file and static HTML document. Each is listed by exact path and SHA-384, in the SRI
  form (`sha384-<base64>`). Images and other inert media are left out. Each file's hash is
  over the exact bytes served, after compression is removed.
- **The CSP is in the manifest.** It is the exact policy the app runs under, and KyVerify
  enforces it in place of the server's header (§3). KyVerify refuses a manifest whose CSP is
  looser than its base policy:
  - no `unsafe-inline`, `unsafe-eval` or `wasm-unsafe-eval`;
  - no host sources in `script-src`;
  - `object-src 'none'`, `base-uri 'none'`, `worker-src 'none'`;
  - `frame-ancestors 'self'`.
- **The apps must build for it:**
  - no inline scripts, inline event handlers or `javascript:` URLs;
  - every `<script>`, and every module in the import map, carries an `integrity` attribute;
  - static HTML entry documents, byte-identical to the build. Per-user or per-install data
    comes from API calls, never from templated HTML. A per-install origin or setting is read
    from an API answer.
  - no service workers and no web workers on a verified page (§3). Crypto wasm lives in
    KyVerify, so a verified page needs no `wasm-unsafe-eval`.
- **`sequence`** rises by one per app and channel. **`min_sequence`** is the oldest release
  of that app and channel still allowed. The signer sets it by hand at each release (owner
  Q10; §1, "Rollback").
- **Canonical form:** RFC 8785 JSON canonicalisation, the same way the steward statements are
  canonical (steward spec "Keys and statements").

### Who signs, and with what

- **Algorithm:** ky-primitives `hybridsig`, ML-DSA-65 + Ed25519, like the rest of the suite.
  The domain is `kyverify-release-v1`, so a release signature can't be replayed as any other
  suite signature. Both halves must verify.
- **Who signs:** the Ky release signer, the same key for all four apps (owner Q3).
  - **At launch:** one offline key, held by the owner.
  - **Later:** a 2-of-3 threshold, the owner plus two named holders, each signing the
    manifest. KyVerify then requires two valid signatures from the three pinned keys. The
    switch is a key rotation (below) and a KyVerify release that pins the three keys.

  CI builds the app and writes the manifest. **The signer signs only after an independent
  rebuild gives a byte-identical manifest** (§8), so a compromised CI runner can't get its
  build signed.
- **Never in CI:** the release private key is never on a CI runner or any server.

### Where the signature and the log live

- **Signed envelope:** `{manifest, signatures: [{key_id, sig}], log_proof}`.
- **Public transparency log: Sigsum** (owner Q2). Every signed manifest's hash is logged
  before release. Sigsum is a minimal log whose tree heads are cosigned by independent
  witnesses, so a proof can be checked offline. `log_proof` holds the inclusion proof and a
  cosigned tree head. KyVerify refuses a manifest without a valid proof and enough witness
  cosignatures. So the release key can't sign a secret, targeted release: whatever it signs
  is public.
- **Where the envelopes are published.** They live in three places, and the transport is never
  trusted (the signature and proof are checked every time):
  - as assets on each app repo's tagged GitHub release;
  - in a release feed, `releases/<app>/<channel>.json`, in a public repository separate from
    the app servers;
  - on each app server, at `/.well-known/kyverify/<app>.json`. That is for Enterprise
    installs without internet egress.
- **Log monitor.** A scheduled job compares every logged entry for the Ky release key against
  the published releases. An entry with no matching tagged release is an alarm: the key
  signed something nobody published.

### How KyVerify learns the signing keys

- **Pinned in KyVerify's package.** Each KyVerify release embeds the release signer's public
  key or keys, the signature threshold, the log's key, the witness keys and the cosignature
  threshold.
- **Rotation is chained by the old key.** A key-rotation statement names the new key or keys.
  It is signed by the old key and by each new key (proof of possession), and it is logged.
  KyVerify accepts a rotation that chains to a key it pins. The next KyVerify release pins
  the new keys.
- **Revocation and loss.** If the release key is lost or stolen, an old key's statement can't
  be trusted. The only way to change the pin is then a KyVerify update through the stores.
  That makes the store's package signature, and our store accounts, the final root of trust
  for KyVerify itself (§9, threats).

### Rollback

- KyVerify keeps, per app and channel, the highest `min_sequence` it has seen, from any
  source. It refuses every release below that.
- Each KyVerify package also embeds a floor at build time. A server that hides newer
  manifests can then only hold KyVerify at the floor of the version installed, never lower.
- A security fix raises `min_sequence` in the next release. Enterprise installs on older
  releases get the "unverified" result after the window closes. They don't get the red
  mismatch.

### Which origin runs which app

KyVerify checks only **enrolled origins**. An origin is enrolled in one of three ways:

- **Built in:** the hosted Zentri service's origins, each tied to its app.
- **Managed:** in Enterprise managed policy, the origins of the customer's own install (§5).
- **Added by the user:** in KyVerify's own UI. The user confirms "Treat
  `https://drive.example` as KyDrive web". A page can ask KyVerify to show this prompt. It
  can't add an origin itself. This is how a self-hosted install is verified.

A release covers any origin enrolled for its app. The manifest names no origin, because
self-hosted and Enterprise installs run on their own domains.

## 2. What KyVerify checks, in short

For an enrolled origin, KyVerify allows only page code that is in a verified, unrevoked
manifest at or above the rollback floor. It enforces the manifest's CSP. A page passes only
when every script it loads is listed, with no unlisted script, worker or wasm, and no service
worker. Only then does KyVerify talk to the page about keys or plaintext (§4, §6).

## 3. Verification in the browser

### What each browser lets an extension see

| Mechanism | Chrome and Edge (MV3) | Firefox (MV3, also MV2) |
| --- | --- | --- |
| Read a response body before the page gets it | **No.** `webRequest` has no body access. | **Yes:** `webRequest.filterResponseData` |
| Block or change a request in a listener | Only for policy-installed extensions (`webRequestBlocking`). Otherwise `webRequest` observes only. | Yes: blocking `webRequest` stays in Firefox MV3. |
| Replace response headers (CSP, `Integrity-Policy`) | **Yes:** `declarativeNetRequest` `modifyHeaders` with `set` | Yes: blocking `onHeadersReceived`, and `declarativeNetRequest` |
| See each request's URL and type | Yes: `webRequest` observes. | Yes |
| Run code before the page's scripts | Content script at `document_start` | Same |
| See the page's JavaScript heap | No. Content scripts run in an isolated world. | No |

Sources: [Chrome webRequest](https://developer.chrome.com/docs/extensions/reference/api/webRequest),
[Chrome declarativeNetRequest](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest),
[Firefox filterResponseData](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/webRequest/filterResponseData).

### Chrome and Edge: make the browser enforce the hashes

Chrome can't show KyVerify the bytes, but it can be made to refuse bytes that don't match. On
each enrolled origin, KyVerify installs `declarativeNetRequest` rules. They **`set`**
(replace) two response headers on documents and frames:

- **`Content-Security-Policy`:** the manifest's CSP. Its `script-src` lists only the SHA-384
  hashes of every accepted release's scripts. How long that header may grow before a browser
  refuses it is unproven, so the apps keep their script files few. `set` removes the server's
  own CSP header. A `<meta>` CSP the page adds can only tighten the policy, because CSP
  policies stack.
- **`Integrity-Policy: blocked-destinations=(script)`:** the browser refuses any script without
  integrity metadata. With `script-src` listing hashes only, a script runs only if its bytes
  hash to a listed value. The browser checks this against the bytes it is about to run.

With no `wasm-unsafe-eval`, the page can't compile WebAssembly. With no `unsafe-eval`,
`eval`, `Function`, string timers and the like are refused. With `worker-src 'none'`, no
worker or service worker can be registered.

**Evidence, unpublished.** sloeberry's extension spike for kydrive Q13 (Major, unpublished,
board folder `kydrive-e2e-extension`) tried this on Chrome. A substituted page brought 16
kinds of hostile code: external, dependent, module, dynamically inserted and inline scripts;
`eval`, `Function`, `setTimeout` strings and async functions; dynamic imports; streamed and
byte-buffer wasm; blob and plain workers; wasm imports; and a second realm. Under the
`declarativeNetRequest` CSP rule, none of the hostile code ran, and the good page ran in full.
A re-fetch-and-compare extension let 14 of the 16 through (a time-of-check-to-time-of-use
gap). A content-script hook extension let 9 through. This is a spike result, not proof.
KyVerify repeats the whole matrix as release gates (§11) before it claims it.

What Chrome and Edge still don't check is in "Honest limits" below.

### Firefox: hash every byte, and enforce the same CSP

- `filterResponseData` hashes each document, script, style, font and wasm response on an
  enrolled origin **before the page gets any of it**. On a mismatch KyVerify writes a stub
  instead (an empty script, or a "blocked" document) and marks the tab red.
- Blocking `onHeadersReceived` sets the same CSP as on Chrome. Whether Firefox applies
  `Integrity-Policy` is unproven. The body hash covers scripts there in any case.
- So on Firefox the HTML document and the CSS are checked too, not only the scripts.
- The spike's Firefox runs never showed the filter firing, so they prove nothing either way
  (unproven, §11).

### Service workers, caches and navigation

- A service worker can answer a navigation from its own cache. That response may never pass
  KyVerify's header rules (unproven per browser; assumed). So:
  - The base CSP has `worker-src 'none'`, so a verified page can't register one.
  - When KyVerify enrols an origin, it removes the origin's service workers and HTTP cache
    (`browsingData.remove` with an origin filter). It does the same again whenever the
    accepted release set changes.
  - At `document_start`, KyVerify's content script checks
    `navigator.serviceWorker.controller`. A controlled page is a mismatch.
- **The HTTP cache:** a cached response saved before the rules were in place could come back
  without them. Clearing the cache at enrolment covers this. Whether `modifyHeaders` applies to
  cache hits is a gate test (§11).
- **The verdict is per document.** KyVerify ties the verdict to the document. Chrome gives
  `documentId`; Firefox gives the tab, frame and navigation. A new navigation starts at
  "unknown", and a verdict never carries over.
- **Frames:** an enrolled page may embed only its own origin's documents, under the same rules.
  KyVerify talks only to the top frame (§6).

### What happens on a mismatch

A mismatch is any of these:

- a blocked script, worker or wasm load;
- a CSP violation;
- a Firefox body hash that doesn't match;
- a request for an executable path that isn't in the manifest;
- a page controlled by a service worker;
- a manifest that is missing, malformed, revoked or below the rollback floor.

KyVerify then does four things:

1. **It blocks encrypted content.** The tab gets no key operation and no plaintext from
   KyVerify until it reloads and verifies. On Chrome the unlisted code never ran. On Firefox
   it was replaced before it ran.
2. **A red badge** goes on KyVerify's toolbar icon. KyVerify also shows a browser
   notification, which sits in browser UI the page can't draw over. Clicking either opens
   KyVerify's own page: what failed (path and hash), which release it expected, and what to
   do.
3. **A report** (owner Q9). KyVerify writes a local, signed record of the mismatch: origin,
   app, release, path, expected and actual hash, time. Where it goes is set out in
   "Mismatch reports" below.
4. **Steward operations stop.** A steward access in progress in that browser profile aborts
   before any re-wrap, whatever the tab.

The CSP stays in force while the page is red: unlisted code keeps being refused.

### Mismatch reports

Owner Q9, as changed on 29 Nov. A report can go to three places:

- **Local, always.** The user can always see the record in KyVerify's own page and export it.
  It never leaves the browser unless one of the next two applies.
- **The Enterprise admin.** If managed config sets `report_endpoint` (an HTTPS URL), KyVerify
  sends the full local record there without asking. That is the Enterprise admin's own
  endpoint. The admin chose it, on devices the admin manages.
- **Zentri, if the user opts in.** The rest of this section designs that option.

**Opt-in, off by default.** On a mismatch, KyVerify's own mismatch page (never the server page)
asks: "Send this report to Zentri security?" It shows the exact payload below, with Send and
Don't send. A "Remember my choice" box turns the answer into a setting, which the user can
change in KyVerify's settings: Ask each time (the default), Always send, or Never send.

- Why opt-in: a report says that this browser opened this origin. That is the user's to share.
  Silent sending would turn every KyVerify install into a telemetry source, and the extension
  people install for distrust of servers would phone home.
- Why the option exists at all: a mismatch on an official release is evidence that a server,
  a CDN or our own build was tampered with. A local record helps one user. Reports sent to us
  let Zentri spot a targeted attack across installs and act on it: revoke, raise
  `min_sequence`, warn the install's operator.
- **Enterprise managed config overrides the user:**
  - `zentri_reports: "off"` removes the question and the setting. Reports go only to the
    Enterprise endpoint, if one is set, and stay local otherwise;
  - `report_endpoint` alone forces reporting on, to the Enterprise's own endpoint.

  Managed config can't force reports to Zentri without the user's choice: Zentri gets a
  report only when a person said yes.

**A minimal payload.** These fields, and nothing else:

```json
{
  "type": "kyverify-report/1",
  "report_id": "<128 random bits, base64url>",
  "origin": "https://drive.krotri.app",
  "app": "kydrive-web",
  "channel": "stable",
  "sequence": 42,
  "kind": "hash-mismatch",
  "resources": [
    {"path": "/assets/index-3f9a.js", "expected": "sha384-…", "observed": "sha384-…"}
  ],
  "kyverify_version": "1.0.0",
  "browser": {"name": "firefox", "version": "151"}
}
```

- `app`, `channel` and `sequence` name the release. A `sequence` means nothing without its app
  and channel.
- `kind` is the mismatch kind from the list above. For a kind with no file hash, such as a CSP
  violation or a service worker, `resources` lists what KyVerify saw, and `observed` may be
  absent.
- `path` is the path only. KyVerify strips the query and the fragment, because a query string
  can carry user data and a fragment can carry a key (KyDrive guest links).
- `browser.version` is the major version only. That is enough to reproduce a browser bug, and
  it adds less to a fingerprint than the full build string.
- **Left out:** user ID, account, org, device, cookies, tokens, page content, file names,
  browsing history, the time of day (the server stamps the day it got the report), and any
  stable install ID.
- `report_id` is fresh for every report, so two reports from one browser can't be linked by
  it. Zentri uses it only to deduplicate retries.

**The endpoint is separate from every app server:** `https://reports.krotri.app`, pinned in the
KyVerify package.

- Why: a hostile app server is one of the parties being checked. If reports went to the app
  server, or through the page, the server under suspicion could read, drop or answer them.
  KyVerify sends reports from its background context, never through the page, and the page
  gets no signal that a report was sent.
- It runs on its own hosts, with its own deploy credentials and none of the app servers'
  database or secrets. So a compromised app server can't read or suppress reports. This
  doesn't protect against Zentri the company: for that, the user keeps the local record, and
  releases stay in the public Sigsum log.
- **TLS, and a pin in KyVerify.** Reports go over HTTPS only. Browser extensions get no API to
  pin a TLS certificate before the request body is sent: Chrome and Edge expose no
  certificate at all, and Firefox's `webRequest.getSecurityInfo` sees it only after the
  upload starts (both unproven until checked at build). So KyVerify pins the endpoint's key
  at the payload: it seals the report with HPKE to a report public key pinned in the package,
  with a backup key pinned beside it. A TLS interceptor, a hostile CA or a wrong DNS answer
  gets only ciphertext. On Firefox, KyVerify also checks the server's SPKI hash against the
  pins and stops sending on a mismatch. A new report key ships in a KyVerify update, like the
  release keys (§1).
- **No IP addresses kept beyond abuse limiting.** The endpoint keeps no access logs with IP
  addresses. The rate limiter keeps a keyed hash of each client IP in memory, under a key that
  rotates every 24 hours. After 24 hours the hashes are gone. Reports are kept 90 days, then
  only aggregate counts per app, release and kind remain.

**Only for official Ky release manifests.** KyVerify offers the Zentri option only when the
expected release is a manifest signed by the Ky release key pinned in KyVerify, with a valid
Sigsum proof (§1).

- Why: Zentri can act only on its own releases. A report about someone else's build tells
  Zentri nothing it can check, and it would leak a private install's origin to us for
  nothing.
- **A self-hosted install that runs its own signed builds:** reports go to that install's
  admin, through managed `report_endpoint`, or stay local. Never to Zentri. (Today KyVerify
  trusts only the Ky release key, so such builds don't verify at all. Any later pin of an
  install's own release key keeps this rule.)
- **A missing or malformed manifest** has no official release to compare with. On the
  built-in hosted origins KyVerify may still offer the option, with `sequence` set to the
  highest it has seen. On other origins it doesn't.
- **A self-hosted install that runs official Ky builds** can be reported. The prompt shows the
  origin, so the user sees that Zentri would learn the install's domain.

**Rate limits.** There are two layers:

- **Per browser, in KyVerify:** at most one Zentri report per origin and release in 24 hours,
  and at most five a day in total. Over the limit, KyVerify keeps the report local and says so.
  A hostile page that triggers mismatches on purpose can't make a browser flood the endpoint.
- **At the endpoint:** a limit per IP hash (above), and a 4 KiB size cap. It has no browser ID
  to limit by, by design.

**A flood of false reports.** Anyone can send a report: there is no account to check, by
design.

- The endpoint drops a report whose `app`, `channel`, `sequence` and `expected` hashes don't
  match a release in the Sigsum log. A forger has to name real releases.
- A report never triggers anything by itself. Nothing is revoked and no user sees a warning
  because of reports. A human triages, and acts only on a mismatch Zentri reproduces: by
  fetching the file from the hosted origin, from more than one network, or with the
  self-hosted install's operator.
- Triage counts distinct IP hashes per release and path, so one sender looks like one sender.
- So a flood can cost triage time and hide a real report in noise. It can't change a verdict,
  a release or anything a user sees.

### Honest limits: what KyVerify can't see

- **Without KyVerify, nothing is checked.** The default web user trusts the server, and the
  notice says so. A hostile server can also serve a page that leaves the notice out. The notice
  protects honest users from a wrong belief. It can't warn them of an attack.
- **Chrome and Edge don't let KyVerify hash the HTML document or the CSS.** Scripts are
  covered, because the browser refuses any script whose hash isn't listed. But a hostile server
  can still change markup and styles. It can redress the page (a fake "verified" line, a
  misleading dialog), and it can leak data through CSS and through forms that submit to the
  server (`form-action` is limited to the app's own origin, which is that same server).
  KyVerify's keys stay safe, because no unlisted code runs to ask for them. Plaintext shown in
  a verified server page (§6) is in a page whose markup the server chose, and anything the
  user types into the page goes to the server, as it always does. Firefox hashes the document
  and the CSS as well. **The product copy says this** (§4, owner Q4).
- **Account passwords.** Page verification protects end-to-end keys, not the KyIdentity
  sign-in password. KyIdentity's sign-in pages are out of KyVerify's scope.
- **Other extensions** with host permissions on an enrolled origin can read and change the
  page. So can malware on the device, or a compromised browser. KyVerify doesn't defend
  against them.
- **Metadata:** each server still sees who, when, sizes and routing. KyPost still sees each
  incoming message as it arrives over SMTP.
- **Browser bugs:** on Chrome, the guarantee rests on Chrome enforcing CSP hashes, SRI and
  `Integrity-Policy` correctly.
- **The Key Steward spec's open point.** Steward spec §10 says "the live server page's own code
  (Chrome and Edge Manifest V3 can't hash the bytes a page ran)". **Restated:** it is still
  true that Chrome and Edge can't show an extension the bytes. But with the CSP and
  `Integrity-Policy` rules above, the browser refuses every script whose bytes don't match a
  signed hash. So for scripts, the gap closes by enforcement instead of observation. That is
  unproven until the §11 gates pass on each browser. For HTML and CSS on Chrome and Edge, the
  gap stays open. The steward never depends on it: steward pages are KyVerify's own extension
  pages, not server pages (§6, "The Key Steward in KyVerify").

## 4. How the web apps detect KyVerify, and the product copy

### Detecting KyVerify

On an enrolled origin, KyVerify's content script runs at `document_start` in the top frame.
It reaches the page only through `window.postMessage`: a one-time hello, then a dedicated
`MessageChannel` port (§6). KyVerify answers the hello only after the document has verified.
Non-enrolled origins get nothing. KyVerify declares no `web_accessible_resources` and no
`externally_connectable` for web origins, so other sites can't detect it.

### The verdict lives in KyVerify's own UI

The in-page text below is a convenience. A hostile page can draw anything, including a
"verified" line. So:

- **The verdict comes from KyVerify's own UI**, which the page can't draw or hide:
  - the toolbar icon and badge (green shield, red on a mismatch, grey for not enrolled);
  - KyVerify's pop-up, which names the app, release, version and source commit;
  - browser notifications.
- Enterprise policy can pin KyVerify's icon to the toolbar (Chrome and Edge
  `ExtensionSettings` `toolbar_pin: force_pinned`; Firefox `ExtensionSettings`, unproven
  whether it pins). KyVerify's first run asks other users to pin it.
- In-page copy never says "verified" without pointing at the toolbar. User help teaches one
  rule: **trust the shield, not the page.**
- **What a fake "verified" buys a hostile page:** on a browser with KyVerify, the hostile code
  doesn't run, or runs without keys, and the toolbar is red. On a browser without KyVerify,
  the user had no protection anyway. The fake text only misleads someone who doesn't look at
  the toolbar. That is the residual risk.

### Product copy

The copy calls KyVerify by its display name, **Zentri Verify**, everywhere. The notice names
the server the user trusts: "Zentri" appears in it only on the hosted service's origins, which
KyVerify and the apps know from the built-in list (§1).

| Where | When | Copy |
| --- | --- | --- |
| Page header, wherever encrypted content is shown; always on, not dismissable | No KyVerify, or the page isn't verified | Hosted: **"Code not verified: you're trusting Zentri's server for this page."** Self-hosted: **"Code not verified: you're trusting this server for this page."** |
| Page header | Verified, Firefox | **"Verified by Zentri Verify. Check the shield in your toolbar."** |
| Page header | Verified, Chrome or Edge | **"Scripts verified by Zentri Verify. Check the shield in your toolbar."** |
| KyVerify pop-up | Green shield, Firefox | "This page's code, layout and styles match release `<version>` of `<app>`, signed and publicly logged." |
| KyVerify pop-up | Green shield, Chrome or Edge | "This page's scripts match release `<version>` of `<app>`, signed and publicly logged. **Chrome and Edge don't let Zentri Verify check the page's HTML and CSS.** The server could still change the page's text and layout, and anything you type into the page goes to the server. Your keys never leave Zentri Verify." |
| KyVerify first run, and user help | Chrome and Edge installs | The same limit, in one sentence: "On Chrome and Edge, Zentri Verify checks scripts, but not HTML and CSS." |
| Page, in place of encrypted content | `require_kyverify` is on and KyVerify is missing or the page isn't verified | "Your organisation requires Zentri Verify to open encrypted content." With the install link, and on mobile a link to the native app. |
| KyVerify mismatch page | A mismatch on an official Ky release, the setting is Ask each time, and managed config hasn't turned the option off | **"Send this report to Zentri security?"** Under it: "This sends only what's shown below: the site, the release, the file hashes that didn't match, and your Zentri Verify and browser versions. No account, no cookies, no page content." Buttons **Send** and **Don't send**, and a box **"Remember my choice"**. |
| KyVerify mismatch page | After sending | "Report sent to Zentri security. A copy stays here." |
| KyVerify mismatch page | Over the rate limit | "Report saved here. Zentri Verify sends at most five reports a day." |
| KyVerify settings | Always | "Mismatch reports to Zentri: Ask each time / Always send / Never send". Under managed config with `zentri_reports: "off"`: "Your organisation has turned this off." |

The Chrome and Edge limit is stated before plaintext ever shows in a server page on those
browsers (owner Q4).

## 5. The Enterprise "require KyVerify" policy

Owner Q6: full enforcement at launch. When an Enterprise sets "require KyVerify":

- members' clients (KyVerify and the native apps) refuse to wrap keys to browser devices
  that aren't KyVerify;
- the policy is signed by the Enterprise steward key, so a server can't forge or drop it.

### The signed policy: a new steward statement

The policy is a steward statement in the existing chain (steward spec "Keys and statements"),
with a new action, `policy`:

| Field | Meaning |
| --- | --- |
| `issuer`, `serial`, `created` | As for every statement. The next serial in the same gap-free chain. |
| `action` | `policy`. |
| `fingerprint` | The current steward's fingerprint: the key that signs. |
| `policy` | `{"require_kyverify": true, "require_unlock_passphrase": false}`. Both fields are required booleans. Unknown fields are refused. |
| `signature` | By the current steward's `signing` key, hybridsig under the same domain `ky-key-steward-v1`. |

- **The effective policy** is the `policy` field of the newest `policy` statement in the
  verified chain. With no `policy` statement, both fields are `false`. A `rotate` keeps it. A
  verified `retire` keeps it too: an install that retires its steward keeps its last signed
  policy until it registers a new steward and signs a new one. That only keeps a stricter rule,
  never a looser one.
- **Signing it.** Administration › Suite settings has a "Require KyVerify" switch and a
  "Require an unlock passphrase" switch. Changing either hands off to KyVerify's steward page,
  as `register` and `rotate` do (steward spec §1, §2): the admin imports the steward key, sees
  the new policy, and KyVerify signs the statement and drops the key. The pane posts it to
  `POST /api/admin/key-steward` (`permAdmin`, step-up). KyIdentity checks it like any
  statement (signature by the current steward, `issuer`, next `serial`, the policy's shape)
  and audits `admin.key_steward_policy_set` with the serial and both values.
- **A steward is needed.** The policy is signed by the steward key, so an Enterprise turns on
  the signed policy only after it registers a steward. Without one, the switches say so. The
  admin can still push `require_verified` through managed browser config (below), which holds
  on managed browsers only.
- **Enterprise only.** It rides on the steward, which exists only on single-tenant installs
  with `KYIDENTITY_KEY_STEWARD=on` (steward spec §3). Every refusal there covers `policy`
  statements too.
- **Published** with the chain: `GET /api/suite/key-steward` for app servers and
  `GET /api/key-steward` for clients. There is no separate unsigned setting. App servers read
  the policy from the chain they already cache and verify (steward spec §4), and pass it to
  their web pages.

### Why a server can't forge or drop it

- **Forge:** only the steward's `signing` key can sign a `policy` statement, and that key is
  never on a server (steward spec §2). A server can't turn the policy on, or off.
- **Drop:** the chain has no gaps, and each `policy` statement has a serial. To hide a policy,
  a server would have to serve the chain cut off before it. Clients refuse that:
  - each client keeps the highest serial and statement hash it has seen, and refuses a chain
    that ends lower, as it does for the access log (steward spec §9);
  - KyVerify and the native apps read the chain from KyIdentity and from the app server, and
    warn loudly when the heads differ;
  - managed config can carry the policy too (below); a client takes the stricter of managed
    and signed values.
- **Residual: a stale tail on first contact.** A client that has never seen the newest
  statement, on an unmanaged device, could be shown a chain cut off before the policy, if
  KyIdentity and every app server it reads work together. This is the steward spec's
  stale-tail risk (§9 there), and closes the same way: key transparency, later.

### How members' clients enforce it

**Every device declares its kind**, inside the device record the account's own key signs when
the device is linked: `native` (a signed native app), `kyverify` (KyVerify in a browser) or
`page` (a key held by a served page). The approving client signs the kind with the rest of the
device record: the device link in KyDrive (extension spec, "Device link and editing") and
KyNotes, cross-signing in KyMessages, the private-key transfer in KyPost. The field's place in
each app's record is a build detail.

When the effective policy has `require_kyverify: true`, KyVerify and the native apps:

- **refuse to approve the link of a `page` device**, and say why;
- **wrap nothing to a browser device whose signed kind isn't `kyverify`**, or that has no
  signed kind. That covers every key the four apps hand to a device: KyDrive vault keys at
  device link, KyPost's private key, KyMessages Olm and Megolm session keys and key-backup
  restores, and KyNotes envelopes;
- **show each member their own `page` devices** and offer to remove them (owner Q5). Keys
  already on such a device stay there until it is removed. Removal follows each app's
  device-removal rules, which rotate where the app rotates.

A KyVerify link always starts in KyVerify's own pop-up, and the approval code shows there.
The approving client's prompt says: "Approve only if this code is in the Zentri Verify toolbar
pop-up, not in a web page."

Server pages still refuse, as before. Under the policy the app servers refuse to register a
`page` device, and their pages open no encrypted content without KyVerify. That stops honest
mistakes. The members' clients are what hold against a hostile server.

### What it closes, and what stays open

- **Closed:** a hostile server can't silently make a page-held key and have members' clients
  wrap to it. A page device has no signed `kyverify` kind, and members' clients wrap nothing to
  it. It can't drop the policy for a client that has seen it, or forge it.
- **Open, a phishing step:** a hostile page can imitate KyVerify's link flow and ask the user to
  approve it from a trusted device. The prompt above, and "trust the shield", are the defence.
  The user can still be fooled.
- **Open, member key authenticity:** an account whose first device was made in a hostile page
  has an identity key that page controls, and can sign any kind. That is the existing member key
  authenticity gap (vault spec `kydrive:docs/superpowers/specs/2026-11-22-e2e-vault-design.md`
  "Key authenticity"), with or without the policy. Key transparency is the later step for both.
- **Open, the stale tail** above.

### Managed browsers: policy the server can't touch

Admin-pushed browser policy adds a layer no server can change:

1. **Force-install KyVerify:**
   - Chrome and Edge: `ExtensionInstallForcelist`, or `ExtensionSettings` `installation_mode:
     force_installed`;
   - Firefox: `ExtensionSettings` `force_installed`.

   The managed policy docs give each store's extension ID.
2. **Managed configuration** on the same channel (`chrome.storage.managed`; Firefox
   `3rdparty` policy, unproven here):
   - `origins`: the install's origins and their apps;
   - `require_verified: true`: KyVerify refuses key operations for any tab not verified;
   - `require_unlock_passphrase: true` (owner Q8);
   - `steward_fingerprint`: the steward spec's managed pin, §10 there;
   - `report_endpoint`: the Enterprise endpoint for mismatch reports (owner Q9, §3);
   - `zentri_reports: "off"`: removes the option to send reports to Zentri (§3).
3. **With KyVerify installed, the CSP rules apply to every enrolled origin anyway.** Only
   signed release code runs there, and signed release code obeys the policy.

Native apps take the same keys through MDM or a config file IT deploys (formats unproven
here).

## 6. Crypto in KyVerify

### What KyVerify carries

- The crypto of all four apps, built from the same sources as the native clients:
  - age with the hybrid recipient (KyDrive);
  - ky-primitives `xwing` and `hybridsig` through `cmd/pqwasm` (KyMessages, KyNotes, and
    every signature);
  - gopenpgp v6 as wasm (KyPost, as the steward spec §2 notes);
  - vodozemac as wasm (KyMessages Olm and Megolm).
- MV3 allows wasm in extension pages with `'wasm-unsafe-eval'` in the `extension_pages` CSP.
  Only KyVerify's own packaged wasm can load there.
- "Small and auditable" is under pressure here: four apps' crypto is a lot of code. Each
  library is pinned by hash and built reproducibly. KyVerify's own code stays thin glue. Bundle
  size and audit cost are unproven.

### Key storage

- **Each KyVerify install is its own device**, of kind `kyverify` (§5), per enrolled origin
  and account. When KyVerify first meets an account, it links as a new device: the extension
  spec's device link (`kydrive:docs/superpowers/specs/2026-11-28-vault-browser-extension.md`,
  "Device link and editing"), approved from an existing device or the recovery key.
  Built for KyDrive (Dec 2026): KyVerify runs KyDrive's own `cmd/vault-browser` wasm in the
  key worker and links a `vault-browser` device through KyDrive's PKCE approval, from its link
  page. Its requests go through the verified tab's content script, so they carry KyDrive's
  origin and KyDrive needs no change. A new account's vault key is made there; an existing one
  opens with its recovery key. KyDrive's sealed bundle is stored under a random passphrase
  KyVerify keeps, so the unlock passphrase below is the only one the user types.
- **It never imports keys a page held** (owner Q5). Those keys were exposed to server-served
  code, and importing them would carry that exposure into KyVerify. If the account has a
  `page` device in this browser, KyVerify offers to remove it after linking.
- **At rest,** private keys sit in KyVerify's IndexedDB. They are encrypted under a
  non-extractable AES-256-GCM `CryptoKey` kept in the same IndexedDB. This stops other
  extension code paths and any page from reading raw key bytes. It does **not** protect a
  copied browser profile.
- **Unlock passphrase** (owner Q8): optional. With one set, the stored keys are wrapped under
  a key derived from it with Argon2id, and KyVerify asks for it once per browser session.
  `require_unlock_passphrase` in managed config or in the signed policy (§5) makes it
  required. It protects a copied profile, at the cost of a prompt.
- **Kept apart per (origin, account).** One enrolled origin can never use another's keys.
- **In use,** keys are unwrapped only in KyVerify's offscreen document (Chrome) or background
  page (Firefox). They are dropped after each operation, and never sent to a content script or
  a page.
  Built (part (a), Dec 2026): the offscreen document or background page starts one dedicated
  key worker (`src/keys/worker.ts`), and keys are unwrapped there. KyPost's library is
  gopenpgp v3, which reads and writes OpenPGP v6 keys.
- **The steward key is never stored** (steward spec §2). It sits in the memory of KyVerify's
  steward page for one operation, then it is dropped.

### The boundary between KyVerify and the page

```text
page (server origin) ──postMessage hello──▶ content script (isolated world, top frame)
      ◀───────── MessageChannel port ──────┘        │ runtime.connect
                                                    ▼
                           KyVerify background / offscreen (keys, crypto)
                                                    │
                           KyVerify's own pages (pop-up, viewer, editor, steward)
```

- **Page to content script.** The content script accepts a message only if:
  - `event.source === window` and `event.origin === location.origin`;
  - it is in the top frame (`all_frames: false`);
  - the origin is enrolled.

  After the hello, only the private `MessagePort` is used. Messages are structured-clone data
  checked against a fixed schema, with size caps. The content script never evaluates page data.
- **Content script to background.** The background checks:
  - `sender.id === runtime.id`;
  - `sender.origin` is enrolled for that app, and `sender.frameId === 0`;
  - on Chrome, `sender.documentId` is the document KyVerify verified.

  The verdict is looked up for that exact document on every message.
- **What a verified page may ask.** A small, per-app set of verbs: open this object for
  display, seal this content to this target, sign this record, report status. No verb returns a
  key, a key handle, a seed or a session key. These steps run only in KyVerify's own UI, never
  for a page:
  - share, add a member, link a device;
  - any steward action;
  - any key export.

  The page can only ask KyVerify to open that UI.
- **Rate limits** per tab and verb, so a page can't use KyVerify as an oracle at scale.

### Plaintext: KyVerify's pages first, then verified server pages on every browser

The KyDrive extension spec keeps plaintext inside extension-owned pages, and gates giving
plaintext to a server page on proving which bytes ran (vault-browser-extension spec, "Release
verification"). Owner Q4 sets the rule:

- **Until a browser's script gates pass** (§11), plaintext opens only in KyVerify's own pages
  on that browser:
  - the KyDrive editor and viewer (CryptPad in KyVerify's extension page);
  - a mail, room and note viewer;
  - key management;
  - the steward page.

  The server page shows the notice and the list views. It asks KyVerify to open an item in
  KyVerify's view.
- **Once a browser's script gates pass,** a verified server page on that browser may receive
  plaintext for display, so the apps keep their own UI. That holds on **every browser**:
  Firefox, Chrome and Edge. On Chrome and Edge the HTML and CSS limit (§3) applies, and the
  product copy states it (§4) before plaintext shows there.
- Keys never go to a server page, on any browser.

### The Key Steward in KyVerify

KyVerify follows the merged steward spec
(`kyid:docs/superpowers/specs/2026-11-28-key-steward-design.md`). The parts KyVerify owns:

- **Generation (§2 there).** The KyIdentity admin pane asks KyVerify to open its steward page.
  KyVerify makes the whole bundle there: `recipient`, `xwing`, `openpgp_v6` and `signing`. It
  shows the fingerprint and exports the private key once:
  - as a file, age-encrypted to a passphrase the admin picks;
  - as text and QR, each in a plain form and a passphrase-encrypted form.

  It signs the public `register` statement and hands only that statement back to the pane. It
  keeps no copy of the private key.
- **Rotate, retire and policy.** The admin imports the file or scans the QR into the steward
  page. KyVerify signs the statement (`rotate`, `retire` or `policy`, §5), then drops the key.
- **Use (§9 there).** Each access follows the same order:
  1. The admin requests access with step-up, in the app's web client. The grant is bound to
     the admin's KyVerify device.
  2. KyVerify **appends the access-log entry to KyIdentity first**
     (`POST /api/admin/key-steward/access-log`).
  3. KyVerify hands the same entry and the grant to the app.
  4. Only then does KyVerify open the steward copies and re-wrap to the successor.

  If the append fails, KyVerify re-wraps nothing.
- **Enterprise only.** KyVerify refuses any steward operation:
  - for an account whose ID token has an `org_id` claim;
  - for any origin on KyVerify's built-in list of hosted-service origins;
  - when the steward chain doesn't verify against the managed or out-of-band pin.
- **Steward use always needs KyVerify,** whatever the policy says. No app accepts a steward
  access from anything but a KyVerify device, and only KyVerify holds the code to open a
  steward copy.
- **Members wrapping to the steward without KyVerify.** On an Enterprise install without the
  policy, a member's web page without KyVerify must still wrap new keys to the steward. Its pin
  is then only as good as the server that served the page. Enterprises that want better sign
  the policy (§5) and push `steward_fingerprint` through managed config.

## 7. Mobile

- **Chrome on Android has no extensions.** Mobile Chrome users get the not-verified notice.
- **iOS Safari** runs extensions only inside an App Store app. KyVerify has no iOS app, so iOS
  web users get the not-verified notice too.
- **Firefox for Android: never** (owner Q7). KyVerify's Firefox package doesn't declare Android
  support, so AMO doesn't offer it there.
- **The verified path on mobile is the native apps:** KyDrive, KyPost, KyMessages and KyNotes
  for Android and iOS. They are signed releases, carry their own crypto, and are `native`
  devices (§5). The mobile web notice links to them.
- Under `require_kyverify`, mobile web refuses encrypted content and points to the native app.

## 8. Distribution

- **Stores:** Chrome Web Store, Firefox Add-ons (AMO) and Edge Add-ons. Each store listing,
  developer account and publisher key belongs to the owner. This design creates none of them.
- **Chrome Web Store verified uploads.** The developer account requires every upload to be
  signed with a publisher key the owner holds. A stolen store password alone can't publish a
  package.
- **Reproducible builds.** Anyone can match a store package to a tagged release:
  - Pinned Node version and lockfile; `npm ci`; `SOURCE_DATE_EPOCH` from the tag; sorted zip
    entries with fixed timestamps and modes; no minification beyond what the tag's config
    states.
  - The build publishes `SHA256SUMS` for every packaged file, and the zip's own hash, on the
    tagged GitHub release.
  - Stores add their own signature files: Chrome `_metadata/`, AMO `META-INF/`. The comparison
    removes those, then requires the remaining files to match the tag byte for byte.
  - AMO requires source for reviewed code. We submit the tagged source.
- **A store-watch job.** It downloads each store's current KyVerify package on a schedule and
  compares it with the tagged release. A package that matches no tag raises an alarm.
- **Update review policy:**
  - Every KyVerify release is a signed tag from `main`. Every change to `main` needs review by
    a second person besides the author. A release needs the owner's approval.
  - Each release lists every change. A change that touches crypto, the verifier, a permission,
    the pins, the policy checks or the boundary in §6 gets its own written review note.
  - **A new browser permission or host permission needs the owner's approval**, and is named in
    the release notes.
  - KyVerify loads no remote code or remote config. MV3 forbids remote code anyway. Its only
    remote inputs are signed manifests, signed steward chains and app data.
  - Release cadence is "rarely": security fixes, new app releases' needs, and browser API
    changes. An emergency fix still needs the reviews above. Store review can take days (AMO
    has human review); that delay is accepted.

## 9. Threats

| Attacker | Goal | Defence |
| --- | --- | --- |
| Hostile or compromised app server, or the hosted operator | Serve changed page code that reads keys or plaintext | **With KyVerify:** on Chrome and Edge, the injected CSP and `Integrity-Policy` make the browser refuse every script whose hash isn't in a signed manifest. On Firefox, every document, script, style and wasm file is hashed before the page gets it. Keys live in KyVerify. On a mismatch KyVerify gives nothing and shows red (§3). **Without KyVerify:** no defence. The notice says so (§4). |
| The same server | Serve an older, signed release with a known bug | `min_sequence` in the newest manifest, kept as KyVerify's floor; a floor built into each KyVerify package (§1, "Rollback"). |
| The same server | Hide newer manifests to keep KyVerify's floor low | Manifests also come from GitHub releases and a separate release feed; the built-in floor. The residual is a KyVerify that is offline from both and on an old package. |
| The same server | Use a service worker, a cached response or a stale document to skip the header rules | `worker-src 'none'`; service workers and cache cleared at enrolment and when the release set changes; a page under a service worker is a mismatch; per-document verdicts. Whether `modifyHeaders` reaches cache hits is a gate (§11). |
| The same server | Change HTML or CSS to redress the page or leak data, on Chrome or Edge | **Not prevented** (§3, "Honest limits"). Scripts still can't run, so no key leaves KyVerify. Plaintext in a verified page can be framed by changed markup. The copy says so (§4). Firefox hashes HTML and CSS. |
| The same server, on Enterprise | Forge, drop or ignore "require KyVerify" and get a page-held key that members wrap to | The policy is a steward-signed statement in the gap-free chain; clients keep the highest serial and compare KyIdentity's and the app's heads. Members' clients wrap nothing to a browser device without a signed `kyverify` kind (§5). **Residuals:** link phishing, member key authenticity, and a stale tail on first contact (§5). |
| Hostile page | Fake "verified" in the page | The verdict is KyVerify's toolbar icon, pop-up and notifications, which the page can't draw. The icon can be pinned by policy. Users are taught "trust the shield". Residual: a user who never looks (§4). |
| Hostile page or script | Get a key, a seed or unlimited decryption out of KyVerify | No verb returns key material. Sender origin, top-frame and document checks. A verdict per document. Sensitive actions run only in KyVerify's UI. Rate limits (§6). |
| Another website | Detect KyVerify or talk to it | No web-accessible resources and no `externally_connectable` for web origins. The content script runs only on enrolled origins. |
| Thief of the release signing key | Sign a malicious release for some users only | Every release must carry a Sigsum inclusion proof with witness cosignatures, so a targeted release is public. The log monitor alarms on any entry with no tagged release. Key rotation through a KyVerify update. Later, a 2-of-3 threshold (owner Q3). |
| Compromised CI or build | Get a backdoored build signed | The signer signs only after an independent rebuild gives a byte-identical manifest. The manifest names the source commit. |
| Thief of a store account, or a compromised store | Ship a malicious KyVerify update, which auto-updates | Chrome Web Store verified uploads; the store-watch job compares packages with tags. **Residual:** a store that signs a package we didn't upload, or an alarm noticed late. KyVerify's own update path is the root of trust. |
| Compromised KyIdentity or app server, on Enterprise | Swap in its own steward key, or hide a steward access | Per the steward spec: pins from managed config or out of band, a chained `rotate`, and the access log appended before any re-wrap and cross-checked by members (steward spec §9, §10). |
| Hosted-service operator | Turn a steward on for hosted users | The steward is Enterprise-only at every layer (steward spec §3). KyVerify refuses steward use for `org_id` tokens and for hosted origins. |
| Thief of a copied browser profile | Read KyVerify's stored keys | The unlock passphrase, optional or required by policy (§6). Without it, the profile is the boundary. |
| Malicious extension, malware, or a compromised browser | Read the page or KyVerify | Out of scope (§3). |
| Log operator, alone or with some witnesses | Show KyVerify a split view of the log | KyVerify needs cosignatures from a threshold of independent witnesses. |
| Zentri, the report endpoint's operator, or anyone watching it | Learn who reported, and what they browse | Opt-in, off by default; the user sees the exact payload. No user, account, cookie, page content or stable install ID; a fresh random `report_id`; path without query or fragment; major browser version only. No IP access logs; rate-limit IP hashes in memory under a key rotated every 24 hours; reports kept 90 days. Only official Ky releases are offered. **Residual:** the report shows that someone at that IP visited that origin, and the origin of a self-hosted install running official builds; Zentri sees the IP while the request is served (§3). |
| Anyone | Spoof reports: frame an honest install, or flood triage | Reports carry no authority: nothing is revoked or shown to users because of them. The endpoint drops reports naming no logged release. Humans act only on a mismatch Zentri reproduces. Per-browser limits in KyVerify, per-IP-hash limits at the endpoint, triage counted by distinct IP hashes. **Residual:** a flood can cost triage time and bury a real report (§3). |
| Hostile server, or a release-key thief | Use the report endpoint as an oracle: learn whether an attack was noticed, or whether a user reports | The endpoint answers every well-formed report with the same `202` and returns nothing about other reports. KyVerify reads only the status code, and no answer changes a verdict. Reports go from KyVerify's background context to a pinned endpoint separate from every app server, sealed to a pinned key, so the page and its server get no signal. Nothing about reports is published per release. |

Residual risks, accepted by the owner on 29 Nov:

- **KyVerify is optional.** Most web users will run without it and trust the server. The notice
  says so.
- **On Chrome and Edge, HTML and CSS are unchecked** (§3). The product copy says so (§4).
- **"Require KyVerify" leaves three gaps:** link phishing, member key authenticity, and a stale
  tail on first contact (§5).
- **The store and our store accounts** are the root of trust for KyVerify itself.
- **Sign-in passwords** are outside KyVerify's protection.

## 10. Build plan (for later; nothing is built)

1. **Release manifests in each app:**
   - SRI on every script;
   - no inline code;
   - static HTML entries;
   - the base CSP;
   - a manifest step in the release build;
   - an independent rebuild check in CI.

   This starts with KyDrive web, then KyPost, KyMessages and KyNotes.
2. **Signing and the log:** the offline signer tool (hybridsig), Sigsum logging, the release
   feed, and the log monitor.
3. **The KyVerify verifier:**
   - Chrome and Edge `declarativeNetRequest` rules;
   - Firefox filter;
   - service worker and cache handling;
   - badge, notifications, the mismatch report and its export, managed endpoint and opt-in
     Zentri report;
   - origin enrolment and managed config.
4. **The KyVerify crypto core and boundary:** wasm builds, key store and unlock passphrase,
   device link with the `kyverify` kind, KyVerify's viewer and editor pages.
5. **The notice and the product copy** in each web app, with KyVerify detection (§4).
6. **The signed policy** (§5): the `policy` statement in ky-primitives, KyIdentity's check and
   pane switches, the device kind in each app's device record, and the wrap refusals in
   KyVerify and each native app.
7. **The steward page and access**, per the steward spec's build plan step 1.
8. **The report endpoint** (`reports.krotri.app`): its own hosts and deploy credentials, the
   HPKE report key and its backup, the release check, rate limits and 90-day retention.
9. **Distribution:** reproducible packaging, the store-watch job, and listings. The owner creates
   the store accounts.

## 11. Gates before KyVerify says "verified" on a browser

Each gate is a test in KyVerify's CI or a recorded manual run, on Chrome, Edge and Firefox.
Each must fail when its defence is removed. Plaintext reaches a server page on a browser only
after that browser's script gates pass (§6).

- **Substituted page:** each of the spike's 16 hostile code kinds, served on an enrolled origin.
  None runs or reaches KyVerify, and the tab goes red. Remove the CSP rule and the test fails.
- **Changed, missing and extra files:** a changed hash, an unlisted path, a missing manifest, a
  bad signature, a missing Sigsum proof, too few cosignatures, a release below the floor.
- **Service worker and cache:** a service worker registered before enrolment; a cached
  document from before the rules; bfcache and back-forward navigation.
- **Firefox:** the filter fires on every enrolled response type, including workers and wasm.
- **Boundary:** messages from a sub-frame, another origin, a navigated document, or a forged
  `event.source`, and over-size or malformed messages. All are refused.
- **Steward:** no re-wrap when the access-log append fails; refusal for `org_id` tokens and
  hosted origins.
- **Signed policy:** a `policy` statement signed by anything but the current steward is
  refused; a chain cut off below the highest serial a client has seen is refused; with
  `require_kyverify` on, KyVerify and each native app wrap nothing to a `page` device or a
  device with no signed kind, and refuse to approve a `page` link.
- **Reports:** with no `report_endpoint` and the Zentri setting at its default, nothing leaves
  the browser until the user chooses Send. A mismatch report goes to the managed
  `report_endpoint`; with `zentri_reports: "off"` the question never shows and nothing goes to
  Zentri. A Zentri report holds only the §3 fields, the query and fragment are stripped, it is
  sealed to the pinned report key, it is never offered for a release not signed by the Ky
  release key, and the per-browser limits hold. The page gets no signal that a report was
  sent.
- **Reproducibility:** two clean builds on different hosts give identical packages; a store
  package matches its tag after store files are removed.

## 12. Questions for the owner

None open. Questions 1–11 are answered (top).

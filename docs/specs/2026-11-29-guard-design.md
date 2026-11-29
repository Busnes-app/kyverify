# Zentri Guard, design

Date: 2026-11-29. **Status: draft for the owner's approval.** Nothing here is built.

Zentri Guard is a browser extension for Chrome, Firefox and Edge. It does three things for the
KyDrive, KyPost, KyMessages and KyNotes web apps:

1. **Verifies page code.** The code a web app's page runs must match a signed, published
   release.
2. **Carries the end-to-end crypto** those web apps use, and keeps the keys out of server pages.
3. **Holds the Enterprise Key Steward**: it makes the key, and it uses it, under the merged
   Key Steward design.

Guard is one of two Zentri extensions. **Zentri Passwords** is a separate extension: a
rebranded Bitwarden fork for KyVault, built later. The two never merge, and Guard never holds
password-manager code. Guard stays small, changes rarely, and every update is reviewed (§8).

References. A prefix names the repo:

| Prefix | Repo, branch, head |
| --- | --- |
| `kyid:` | KyIdentity-server `master` `594cf68` |
| `kydrive:` | kydrive-server `master` `40440c6` |

"Unproven" marks a claim this note did not check in code or by running it.

## Owner decisions this design follows (28–29 Nov 2026)

- **One brand, two extensions:** Zentri Guard here, and Zentri Passwords later.
- **Guard's job:** verify page code, carry the web crypto, and generate and use the Key Steward
  (`kyid:docs/superpowers/specs/2026-11-28-key-steward-design.md`). Guard writes the steward
  access-log entry to KyIdentity before any re-wrap (steward spec §9, "Order").
- **Guard is optional by default.** This replaces the 28 Nov rule that encrypted content opens
  only with the extension (kydrive decisions D13; steward spec "Web trust"). Both are amended
  in their own repos.
  - **Without Guard:** the web apps still open encrypted content. They show a clear,
    persistent notice: **"Code not verified: you're trusting Zentri's server for this page."**
  - **With Guard:** the notice turns to verified.
  - **Enterprise policy:** an org setting can **require** Guard. That org's web apps then refuse
    encrypted content without it.
  - **Steward use always requires Guard.** The steward exists only on Enterprise.
  - Why: closing the gap matters, but making Guard mandatory for everyone causes churn. Proton
    and Tuta don't verify their web code at all.

## Prior art, and what we borrow

| Project | What it does | What Guard borrows | Where Guard differs |
| --- | --- | --- | --- |
| **Meta Code Verify** (WhatsApp Web, Messenger, Instagram, Facebook; open source) | Checks that the scripts on the page match a manifest whose root hash a third party publishes (Cloudflare). A toolbar icon shows the result: green, orange or red. | The **toolbar icon is the verdict**: the page can't draw it. A manifest of every script hash. Publishing through a party independent of the app server. | Code Verify reports and does not block. Guard **blocks** non-manifest scripts and refuses key operations. Code Verify trusts one CDN. Guard checks a signature plus a public log. |
| **WEBCAT**, Freedom of the Press Foundation (SecureDrop) | Enrolled sites publish signed manifests that cover every file and the CSP. Signers and enrolment go into a transparency log (Sigstore at first, Sigsum in later work: unproven here). A browser extension checks every response before the page gets it. Enrolment changes have a cool-down. | **The CSP is part of the signed manifest.** A manifest covers **every executable file**. Signatures must appear in a **public transparency log**, with an offline-checkable inclusion proof. Checking the response **before it runs**. | WEBCAT's checking runs on Firefox (it needs `filterResponseData`). Guard adds a Chrome and Edge path that enforces hashes through CSP (§3). Guard's signers are fixed in the extension, not chosen per site. |
| **Chrome Isolated Web Apps** and signed web bundles | The app ships as a signed web bundle. The signing key derives its origin (`isolated-app://…`), and a strict CSP is required. Enterprise policy installs it on managed devices. | **No remote code**, a strict CSP with no `unsafe-inline` or `unsafe-eval`, and **admin force-install through enterprise policy** as the path to an enforced guarantee. | IWAs need a separate origin and install, and they run on ChromeOS and desktop Chrome only. Guard keeps the apps' ordinary HTTPS origins and works on Firefox too. |

To watch: browser vendors have proposed native web code transparency built on SRI and the
`Integrity-Policy` header (for example WAICT). If a browser ships it, Guard's Chrome path (§3)
could lean on it. Its status is unproven here.

## 1. Release signing

### The manifest

Each web app's release build writes one manifest. A **release** is one build of one app on
one channel:

```json
{
  "type": "zentri-guard-release/1",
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
- **The CSP is in the manifest.** It is the exact policy the app runs under, and Guard
  enforces it in place of the server's header (§3). Guard refuses a manifest whose CSP is
  looser than Guard's base policy:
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
    Guard, so a verified page needs no `wasm-unsafe-eval`.
- **`sequence`** rises by one per app and channel. **`min_sequence`** is the oldest release
  of that app and channel still allowed (§1, "Rollback").
- **Canonical form:** RFC 8785 JSON canonicalisation, the same way the steward statements are
  canonical (steward spec "Keys and statements").

### Who signs, and with what

- **Algorithm:** ky-primitives `hybridsig`, ML-DSA-65 + Ed25519, like the rest of the suite.
  The domain is `zentri-guard-release-v1`, so a release signature can't be replayed as any
  other suite signature. Both halves must verify.
- **Who signs:** a Zentri release signer, the same key for all four apps. The key is offline
  and held by the owner. CI builds the app and writes the manifest. **The signer signs only
  after an independent rebuild gives a byte-identical manifest** (§8), so a compromised CI
  runner can't get its build signed. Whether to use one key or a 2-of-3 threshold is open
  question 3.
- **Never in CI:** the release private key is never on a CI runner or any server.

### Where the signature and the log live

- **Signed envelope:** `{manifest, signatures: [{key_id, sig}], log_proof}`.
- **Public transparency log.** Every signed manifest's hash is logged before release. The
  default is **Sigsum**: a minimal log whose tree heads are cosigned by independent witnesses,
  so a proof can be checked offline (open question 2). `log_proof` holds the inclusion proof
  and a cosigned tree head. Guard refuses a manifest without a valid proof and enough witness
  cosignatures. So the release key can't sign a secret, targeted release: whatever it signs
  is public.
- **Where the envelopes are published.** They live in three places, and the transport is never
  trusted (the signature and proof are checked every time):
  - as assets on each app repo's tagged GitHub release;
  - in a release feed, `releases/<app>/<channel>.json`, in a public repository separate from
    the app servers;
  - on each app server, at `/.well-known/zentri-guard/<app>.json`. That is for Enterprise
    installs without internet egress.
- **Log monitor.** A scheduled job compares every logged entry for the Zentri release key
  against the published releases. An entry with no matching tagged release is an alarm: the
  key signed something nobody published.

### How Guard learns the signing keys

- **Pinned in Guard's package.** Each Guard release embeds the release signer's public key or
  keys, the log's key, the witness keys and the cosignature threshold.
- **Rotation is chained by the old key.** A key-rotation statement names the new key. It is
  signed by the old key and by the new key (proof of possession), and it is logged. Guard
  accepts a rotation that chains to a key it pins. The next Guard release pins the new key.
- **Revocation and loss.** If the release key is lost or stolen, an old key's statement can't
  be trusted. The only way to change the pin is then a Guard update through the stores. That
  makes the store's package signature, and our store accounts, the final root of trust for
  Guard itself (§9, threats).

### Rollback

- Guard keeps, per app and channel, the highest `min_sequence` it has seen, from any source.
  It refuses every release below that.
- Each Guard package also embeds a floor at build time. A server that hides newer manifests
  can then only hold Guard at the floor of the Guard version installed, never lower.
- A security fix raises `min_sequence` in the next release. Enterprise installs on older
  releases get the "unverified" result after the window closes. They don't get the red
  mismatch.

### Which origin runs which app

Guard checks only **enrolled origins**. An origin is enrolled in one of three ways:

- **Built in:** the hosted service's origins, each tied to its app.
- **Managed:** in Enterprise managed policy, the origins of the customer's own install (§5).
- **Added by the user:** in Guard's own UI. The user confirms "Treat `https://drive.example`
  as KyDrive web". A page can ask Guard to show this prompt. It can't add an origin itself.

A release covers any origin enrolled for its app. The manifest names no origin, because
Enterprise installs run on the customer's own domains.

## 2. What Guard checks, in short

For an enrolled origin, Guard allows only page code that is in a verified, unrevoked manifest
at or above the rollback floor. It enforces the manifest's CSP. A page passes only when every
script it loads is listed, with no unlisted script, worker or wasm, and no service worker.
Only then does Guard talk to the page about keys or plaintext (§4, §6).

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

Chrome can't show Guard the bytes, but it can be made to refuse bytes that don't match. On
each enrolled origin, Guard installs `declarativeNetRequest` rules. They **`set`** (replace) two
response headers on documents and frames:

- **`Content-Security-Policy`:** the manifest's CSP. Its `script-src` lists only the SHA-384
  hashes of every accepted release's scripts. How long that header may grow before a browser
  refuses it is unproven, so the apps keep their script files few. `set` removes the server's own CSP header. A
  `<meta>` CSP the page adds can only tighten the policy, because CSP policies stack.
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
gap). A content-script hook extension let 9 through. This is a spike result, not proof. Guard
repeats the whole matrix as release gates (§11) before it claims it.

What Chrome and Edge still don't check is in "Honest limits" below.

### Firefox: hash every byte, and enforce the same CSP

- `filterResponseData` hashes each document, script, style, font and wasm response on an
  enrolled origin **before the page gets any of it**. On a mismatch Guard writes a stub
  instead (an empty script, or a "blocked" document) and marks the tab red.
- Blocking `onHeadersReceived` sets the same CSP as on Chrome. Whether Firefox applies
  `Integrity-Policy` is unproven. The body hash covers scripts there in any case.
- So on Firefox the HTML document and the CSS are checked too, not only the scripts.
- The spike's Firefox runs never showed the filter firing, so they prove nothing either way
  (unproven, §11).

### Service workers, caches and navigation

- A service worker can answer a navigation from its own cache. That response may never pass
  Guard's header rules (unproven per browser; assumed). So:
  - The base CSP has `worker-src 'none'`, so a verified page can't register one.
  - When Guard enrols an origin, it removes the origin's service workers and HTTP cache
    (`browsingData.remove` with an origin filter). It does the same again whenever the
    accepted release set changes.
  - At `document_start`, Guard's content script checks `navigator.serviceWorker.controller`.
    A controlled page is a mismatch.
- **The HTTP cache:** a cached response saved before the rules were in place could come back
  without them. Clearing the cache at enrolment covers this. Whether `modifyHeaders` applies to
  cache hits is a gate test (§11).
- **The verdict is per document.** Guard ties the verdict to the document. Chrome gives
  `documentId`; Firefox gives the tab, frame and navigation. A new navigation starts at
  "unknown", and a verdict never carries over.
- **Frames:** an enrolled page may embed only its own origin's documents, under the same rules.
  Guard talks only to the top frame (§6).

### What happens on a mismatch

A mismatch is any of these:

- a blocked script, worker or wasm load;
- a CSP violation;
- a Firefox body hash that doesn't match;
- a request for an executable path that isn't in the manifest;
- a page controlled by a service worker;
- a manifest that is missing, malformed, revoked or below the rollback floor.

Guard then does four things:

1. **It blocks encrypted content.** The tab gets no key operation and no plaintext from Guard
   until it reloads and verifies. On Chrome the unlisted code never ran. On Firefox it was
   replaced before it ran.
2. **A red badge** goes on Guard's toolbar icon. Guard also shows a browser notification, which
   sits in browser UI the page can't draw over. Clicking either opens Guard's own page: what
   failed (path and hash), which release it expected, and what to do.
3. **A report.** Guard writes a local, signed record of the mismatch: origin, app, release,
   path, expected and actual hash, time. The user can export it. Sending it anywhere
   automatically is open question 9.
4. **Steward operations stop.** A steward access in progress in that browser profile aborts
   before any re-wrap, whatever the tab.

The CSP stays in force while the page is red: unlisted code keeps being refused.

### Honest limits: what Guard can't see

- **Without Guard, nothing is checked.** The default web user trusts the server, and the
  notice says so. A hostile server can also serve a page that leaves the notice out. The notice
  protects honest users from a wrong belief. It can't warn them of an attack.
- **Chrome and Edge don't let Guard hash the HTML document or the CSS.** Scripts are covered,
  because the browser refuses any script whose hash isn't listed. But a hostile server can
  still change markup and styles. It can redress the page (a fake "verified" line, a
  misleading dialog), and it can leak data through CSS and through forms that submit to the
  server (`form-action` is limited to the app's own origin, which is that same server). Guard's
  keys and plaintext stay safe, because no unlisted code runs to ask for them. But anything the
  user types into the page goes to the server, as it always does. Firefox hashes the document
  and the CSS as well.
- **Account passwords.** Page verification protects end-to-end keys, not the KyIdentity sign-in
  password. KyIdentity's sign-in pages are out of Guard's scope.
- **Other extensions** with host permissions on an enrolled origin can read and change the
  page. So can malware on the device, or a compromised browser. Guard doesn't defend against
  them.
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
  gap stays open. The steward never depends on it: steward pages are Guard's own extension
  pages, not server pages (§6, "The Key Steward in Guard").

## 4. How the web apps detect Guard, and the notice

- **By default, the page shows the notice**, always on and not dismissable, in the app's header
  wherever encrypted content is shown: **"Code not verified: you're trusting Zentri's server for
  this page."**
- **Detecting Guard.** On an enrolled origin, Guard's content script runs at `document_start` in
  the top frame. It reaches the page only through `window.postMessage`: a one-time hello, then a
  dedicated `MessageChannel` port (§6). Guard answers the hello only after the document has
  verified. Non-enrolled origins get nothing. Guard declares no `web_accessible_resources` and
  no `externally_connectable` for web origins, so other sites can't detect it.
- **With Guard and a verified page,** the page's notice changes to **"Verified by Zentri Guard.
  Check the shield in your toolbar."** The in-page text is a convenience. A hostile page can
  draw anything, including that line. So:
  - **The verdict comes from Guard's own UI:**
    - the toolbar icon and badge (green shield, red on a mismatch, grey for not enrolled);
    - Guard's pop-up, which names the app, release, version and source commit;
    - browser notifications.
    The page can't draw or hide any of these.
  - Enterprise policy can pin Guard's icon to the toolbar (Chrome and Edge `ExtensionSettings`
    `toolbar_pin: force_pinned`; Firefox `ExtensionSettings`, unproven whether it pins). Guard's
    first run asks other users to pin it.
  - In-page copy never says "verified" without pointing at the toolbar. User help teaches one
    rule: **trust the shield, not the page.**
- **What a fake "verified" buys a hostile page:** on a browser with Guard, the hostile code
  doesn't run, or runs without keys, and the toolbar is red. On a browser without Guard, the
  user had no protection anyway. The fake text only misleads someone who doesn't look at the
  toolbar. That is the residual risk.

## 5. The Enterprise "require Guard" policy

### Where it is set

- In **KyIdentity, as an org policy:** `require_guard` on the org. Enterprise is a dedicated
  single-tenant install, so in practice this is the install's default org
  (`kyid:docs/superpowers/specs/2026-11-19-tenancy-design.md`, Plans and orgs).
- Set from Administration › Suite settings. `permAdmin` with step-up, audited
  `admin.require_guard_changed`. The same pattern as the suite settings
  (`kyid:internal/api/suite_settings_handlers.go`).
- Published to app servers on the suite directory route, and to clients on a public read, like
  `GET /api/appearance`. Enterprise-only: the setting answers `404` in multi-tenant mode, as
  the steward routes do (steward spec §3).

### How each app enforces it

- **The app servers** (KyDrive, KyPost, KyMessages, KyNotes) read the policy and pass it to their
  web pages. When it is on:
  - The page opens no encrypted content and holds no keys unless Guard has verified it. Without
    Guard it shows "Your organisation requires Zentri Guard to open encrypted content", with
    the install link. File, mail, room and notebook management keep working.
  - The server refuses to register a new browser device that isn't a Guard device (a
    `device_kind` field). The server can't check that claim. It only stops an honest page from
    making a page-held key.
- **Native apps** are unaffected. They are signed releases.

### Why a hostile server can't just drop it, and where it can

The server serves the page. A hostile or compromised server can serve a page that ignores
`require_guard`, or a policy that says it is off. **So on its own, the server-side setting only
protects against honest mistakes.** The enforcement that holds against the server comes from
outside it:

1. **Admin-pushed extension policy.** The admin force-installs Guard through browser enterprise
   policy. The server can't change browser policy:
   - Chrome and Edge: `ExtensionInstallForcelist`, or `ExtensionSettings` `installation_mode:
     force_installed`;
   - Firefox: `ExtensionSettings` `force_installed`.

   The same policy channel carries Guard's **managed configuration**
   (`chrome.storage.managed`; Firefox `3rdparty` policy, unproven here):
   - `origins`: the install's origins and their apps;
   - `require_verified: true`;
   - `steward_fingerprint`: the steward spec's managed pin, §10 there.
2. **With Guard installed, the CSP rules apply to every enrolled origin anyway.** Only signed
   release code runs there, and signed release code obeys `require_guard`. A hostile server
   would need unsigned code, and Guard blocks it.
3. **Keys follow the policy.** On a managed browser with `require_verified`, Guard refuses
   key operations for any tab not verified. The user's keys live in Guard, not in the page
   (§6).

**Where it doesn't hold:** on an unmanaged browser (a personal laptop, or a phone), a hostile
server can serve a page that ignores the policy and asks the user to sign in and make a new
page-held key. Only clients the server doesn't control can refuse that. Open question 6 asks
whether members' clients should refuse to wrap keys to non-Guard browser devices when the
policy is on. That needs the policy signed by something other than the server.

## 6. Crypto in Guard

### What Guard carries

- The crypto of all four apps, built from the same sources as the native clients:
  - age with the hybrid recipient (KyDrive);
  - ky-primitives `xwing` and `hybridsig` through `cmd/pqwasm` (KyMessages, KyNotes, and
    every signature);
  - gopenpgp v6 as wasm (KyPost, as the steward spec §2 notes);
  - vodozemac as wasm (KyMessages Olm and Megolm).
- MV3 allows wasm in extension pages with `'wasm-unsafe-eval'` in the `extension_pages` CSP.
  Only Guard's own packaged wasm can load there.
- "Small and auditable" is under pressure here: four apps' crypto is a lot of code. Each
  library is pinned by hash and built reproducibly. Guard's own code stays thin glue. Bundle
  size and audit cost are unproven.

### Key storage

- **Each Guard install is its own device**, per enrolled origin and account. When Guard first
  meets an account, it links as a new device: the extension spec's device link
  (`kydrive:docs/superpowers/specs/2026-11-28-vault-browser-extension.md`, "Device link and
  editing"), approved from an existing device or the recovery key. **By default, Guard does
  not import keys a page held.** Those keys were exposed to server-served code (open
  question 5).
- **At rest,** private keys sit in Guard's IndexedDB. They are encrypted under a non-extractable
  AES-256-GCM `CryptoKey` kept in the same IndexedDB. This stops other extension code paths
  and any page from reading raw key bytes. It does **not** protect a copied browser profile.
  An optional unlock passphrase (Argon2id) is open question 8.
- **Kept apart per (origin, account).** One enrolled origin can never use another's keys.
- **In use,** keys are unwrapped only in Guard's offscreen document (Chrome) or background page
  (Firefox). They are dropped after each operation, and never sent to a content script or a
  page.
- **The steward key is never stored** (steward spec §2). It sits in the memory of Guard's
  steward page for one operation, then it is dropped.

### The boundary between Guard and the page

```text
page (server origin) ──postMessage hello──▶ content script (isolated world, top frame)
      ◀───────── MessageChannel port ──────┘        │ runtime.connect
                                                    ▼
                              Guard background / offscreen (keys, crypto)
                                                    │
                              Guard's own pages (pop-up, viewer, editor, steward)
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
  - on Chrome, `sender.documentId` is the document Guard verified.

  The verdict is looked up for that exact document on every message.
- **What a verified page may ask.** A small, per-app set of verbs: open this object for
  display, seal this content to this target, sign this record, report status. No verb returns a
  key, a key handle, a seed or a session key. These steps run only in Guard's own UI, never
  for a page:
  - share, add a member, link a device;
  - any steward action;
  - any key export.

  The page can only ask Guard to open that UI.
- **Rate limits** per tab and verb, so a page can't use Guard as an oracle at scale.

### Plaintext: Guard's pages first, verified server pages later

The KyDrive extension spec keeps plaintext inside extension-owned pages, and gates giving
plaintext to a server page on proving which bytes ran (vault-browser-extension spec, "Release
verification"). Guard follows it:

- **At launch, plaintext opens in Guard's own pages:**
  - the KyDrive editor and viewer (CryptPad in Guard's extension page);
  - a mail, room and note viewer;
  - key management;
  - the steward page.

  The server page shows the verified notice and the list views. It asks Guard to open an item
  in Guard's view.
- **Later, per browser,** once the §11 gates pass on it: a verified server page may receive
  plaintext for display, so the apps keep their own UI. Firefox is likely first, because it
  hashes documents and CSS too. On Chrome and Edge it depends on accepting the HTML and CSS
  limit above. Which pages get this is open question 4.

### The Key Steward in Guard

Guard follows the merged steward spec (`kyid:docs/superpowers/specs/2026-11-28-key-steward-design.md`).
The parts Guard owns:

- **Generation (§2 there).** The KyIdentity admin pane asks Guard to open its steward page.
  Guard makes the whole bundle there: `recipient`, `xwing`, `openpgp_v6` and `signing`. It
  shows the fingerprint and exports the private key once:
  - as a file, age-encrypted to a passphrase the admin picks;
  - as text and QR, each in a plain form and a passphrase-encrypted form.

  It signs the public `register` statement and hands only that statement back to the pane. It
  keeps no copy of the private key.
- **Rotate and retire.** The admin imports the file or scans the QR into the steward page.
  Guard signs the statement, then drops the key.
- **Use (§9 there).** Each access follows the same order:
  1. The admin requests access with step-up, in the app's web client. The grant is bound to
     the admin's Guard device.
  2. Guard **appends the access-log entry to KyIdentity first**
     (`POST /api/admin/key-steward/access-log`).
  3. Guard hands the same entry and the grant to the app.
  4. Only then does Guard open the steward copies and re-wrap to the successor.

  If the append fails, Guard re-wraps nothing.
- **Enterprise only.** Guard refuses any steward operation:
  - for an account whose ID token has an `org_id` claim;
  - for any origin on Guard's built-in list of hosted-service origins;
  - when the steward chain doesn't verify against the managed or out-of-band pin.
- **Steward use always needs Guard,** whatever `require_guard` says. No app accepts a steward
  access from anything but a Guard device, and only Guard holds the code to open a steward copy.
- **Members wrapping to the steward without Guard.** On an Enterprise install, a member's web
  page without Guard must still wrap new keys to the steward. Its pin is then only as good as
  the server that served the page. The Key Steward amendment says this. Enterprises that want
  better set `require_guard` and push `steward_fingerprint` through managed policy.

## 7. Mobile

- **Chrome on Android has no extensions.** Mobile Chrome users get the unverified notice.
- **iOS Safari** runs extensions only inside an App Store app. Guard has no iOS app, so iOS web
  users get the unverified notice too.
- **Firefox for Android** supports extensions. Whether to support Guard there is open
  question 7.
- **The verified path on mobile is the native apps:** KyDrive, KyPost, KyMessages and KyNotes for
  Android and iOS. They are signed releases and carry their own crypto. The mobile web notice
  links to them.
- Under `require_guard`, mobile web refuses encrypted content and points to the native app.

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
- **A store-watch job.** It downloads each store's current Guard package on a schedule and
  compares it with the tagged release. A package that matches no tag raises an alarm.
- **Update review policy:**
  - Every Guard release is a signed tag from `main`. Every change to `main` needs review by a
    second person besides the author. A release needs the owner's approval.
  - Each release lists every change. A change that touches crypto, the verifier, a permission,
    the pins or the boundary in §6 gets its own written review note.
  - **A new browser permission or host permission needs the owner's approval**, and is named in
    the release notes.
  - Guard loads no remote code or remote config. MV3 forbids remote code anyway. Its only
    remote inputs are signed manifests, signed steward chains and app data.
  - Release cadence is "rarely": security fixes, new app releases' needs, and browser API
    changes. An emergency fix still needs the reviews above. Store review can take days (AMO
    has human review); that delay is accepted.

## 9. Threats

| Attacker | Goal | Defence |
| --- | --- | --- |
| Hostile or compromised app server, or the hosted operator | Serve changed page code that reads keys or plaintext | **With Guard:** on Chrome and Edge, the injected CSP and `Integrity-Policy` make the browser refuse every script whose hash isn't in a signed manifest. On Firefox, every document, script, style and wasm file is hashed before the page gets it. Keys live in Guard. On a mismatch Guard gives nothing and shows red (§3). **Without Guard:** no defence. The notice says so (§4). |
| The same server | Serve an older, signed release with a known bug | `min_sequence` in the newest manifest, kept as Guard's floor; a floor built into each Guard package (§1, "Rollback"). |
| The same server | Hide newer manifests to keep Guard's floor low | Manifests also come from GitHub releases and a separate release feed; the built-in floor. The residual is a Guard that is offline from both and on an old package. |
| The same server | Use a service worker, a cached response or a stale document to skip the header rules | `worker-src 'none'`; service workers and cache cleared at enrolment and when the release set changes; a page under a service worker is a mismatch; per-document verdicts. Whether `modifyHeaders` reaches cache hits is a gate (§11). |
| The same server | Change HTML or CSS to redress the page or leak data, on Chrome or Edge | **Not prevented** (§3, "Honest limits"). Scripts still can't run, so no key or plaintext leaves Guard. Firefox hashes HTML and CSS. |
| The same server | Drop or forge `require_guard` | Admin-pushed browser policy force-installs Guard and its managed config. Signed release code obeys the policy, and unsigned code doesn't run. **Holds on managed browsers only** (§5). |
| Hostile page | Fake "verified" in the page | The verdict is Guard's toolbar icon, pop-up and notifications, which the page can't draw. The icon can be pinned by policy. Users are taught "trust the shield". Residual: a user who never looks (§4). |
| Hostile page or script | Get a key, a seed or unlimited decryption out of Guard | No verb returns key material. Sender origin, top-frame and document checks. A verdict per document. Sensitive actions run only in Guard's UI. Rate limits (§6). |
| Another website | Detect Guard or talk to it | No web-accessible resources and no `externally_connectable` for web origins. The content script runs only on enrolled origins. |
| Thief of the release signing key | Sign a malicious release for some users only | Every release must carry a log inclusion proof with witness cosignatures, so a targeted release is public. The log monitor alarms on any entry with no tagged release. Key rotation through a Guard update. Open question 3: a threshold key. |
| Compromised CI or build | Get a backdoored build signed | The signer signs only after an independent rebuild gives a byte-identical manifest. The manifest names the source commit. |
| Thief of a store account, or a compromised store | Ship a malicious Guard update, which auto-updates | Chrome Web Store verified uploads; the store-watch job compares packages with tags. **Residual:** a store that signs a package we didn't upload, or an alarm noticed late. Guard's own update path is the root of trust. |
| Compromised KyIdentity or app server, on Enterprise | Swap in its own steward key, or hide a steward access | Per the steward spec: pins from managed config or out of band, a chained `rotate`, and the access log appended before any re-wrap and cross-checked by members (steward spec §9, §10). |
| Hosted-service operator | Turn a steward on for hosted users | The steward is Enterprise-only at every layer (steward spec §3). Guard refuses steward use for `org_id` tokens and for hosted origins. |
| Malicious extension, malware, or a compromised browser | Read the page or Guard | Out of scope (§3). |
| Log operator, alone or with some witnesses | Show Guard a split view of the log | Guard needs cosignatures from a threshold of independent witnesses. |

Residual risks (accepted, subject to the owner's approval):

- **Guard is optional.** Most web users will run without it and trust the server. The notice
  says so.
- **On Chrome and Edge, HTML and CSS are unchecked** (§3).
- **Unmanaged browsers can't enforce `require_guard`** against a hostile server (§5).
- **The store and our store accounts** are the root of trust for Guard itself.
- **Sign-in passwords** are outside Guard's protection.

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
3. **The Guard verifier:**
   - Chrome and Edge `declarativeNetRequest` rules;
   - Firefox filter;
   - service worker and cache handling;
   - badge, notifications and mismatch report;
   - origin enrolment and managed config.
4. **The Guard crypto core and boundary:** wasm builds, key store, device link, Guard's viewer
   and editor pages.
5. **The notice** in each web app, with Guard detection.
6. **`require_guard`** in KyIdentity and each app.
7. **The steward page and access**, per the steward spec's build plan step 1.
8. **Distribution:** reproducible packaging, the store-watch job, and listings. The owner creates
   the store accounts.

## 11. Gates before Guard says "verified" on a browser

Each gate is a test in Guard's CI or a recorded manual run, on Chrome, Edge and Firefox. Each
must fail when its defence is removed.

- **Substituted page:** each of the spike's 16 hostile code kinds, served on an enrolled origin.
  None runs or reaches Guard, and the tab goes red. Remove the CSP rule and the test fails.
- **Changed, missing and extra files:** a changed hash, an unlisted path, a missing manifest, a
  bad signature, a missing log proof, too few cosignatures, a release below the floor.
- **Service worker and cache:** a service worker registered before enrolment; a cached
  document from before the rules; bfcache and back-forward navigation.
- **Firefox:** the filter fires on every enrolled response type, including workers and wasm.
- **Boundary:** messages from a sub-frame, another origin, a navigated document, or a forged
  `event.source`, and over-size or malformed messages. All are refused.
- **Steward:** no re-wrap when the access-log append fails; refusal for `org_id` tokens and
  hosted origins.
- **Reproducibility:** two clean builds on different hosts give identical packages; a store
  package matches its tag after store files are removed.

## 12. Open questions for the owner

1. **Licence.** Options:
   - (a) Apache-2.0: permissive, with a patent grant. Others can reuse the verifier and the
     manifest format, which helps it become a common practice.
   - (b) AGPL-3.0: strong copyleft. Its network clause adds little for a browser extension.
   - (c) MPL-2.0: copyleft per file. Changes to Guard's files stay open, and embedding in other
     products is allowed.
   - (d) GPL-3.0: copyleft, and compatible with Zentri Passwords' Bitwarden GPL-3.0 code. That
     isn't needed, though, because the two never merge.

   **Recommendation: (a) Apache-2.0.** Guard's value is that anyone can audit and rebuild it,
   and a permissive licence with a patent grant gives the verifier the widest reuse. Choose (c)
   if forks must publish changes. `LICENSE` is a placeholder until you decide.
2. **Transparency log.** Options:
   - (a) Sigsum: minimal, with witness cosigning and proofs that check offline;
   - (b) Sigstore Rekor: widely used, but it relies on an online lookup or bundle, and on
     Sigstore's infrastructure;
   - (c) a log run by Zentri, witnessed by third parties.

   **Recommendation: (a).** Its proofs check offline inside Guard, and its witnesses are
   independent of us.
3. **Release key custody.** Options:
   - (a) one offline hybridsig key held by the owner;
   - (b) a 2-of-3 threshold: the owner plus two named holders, each signing the manifest;
   - (c) (a) at launch, then (b).

   **Recommendation: (c).** A threshold stops one stolen key from signing, but it needs people
   and a ceremony that don't exist yet. The log already makes a single-key misuse public.
4. **Plaintext to verified server pages.** Options:
   - (a) never: plaintext only in Guard's own pages;
   - (b) Firefox first, once the gates pass, and Chrome and Edge later if you accept the HTML
     and CSS limit;
   - (c) every browser, once the script gates pass.

   **Recommendation: (b).** It keeps the apps' own UI where the browser lets us check
   everything. Before (c), state the Chrome HTML and CSS limit in the product copy.
5. **Keys a page held before Guard.** Options:
   - (a) Guard links as a new device, and offers to remove the page-held device;
   - (b) Guard imports the page's keys.

   **Recommendation: (a).** The page's keys were exposed to server-served code. Importing them
   would carry that exposure into Guard.
6. **`require_guard` against a hostile server on unmanaged browsers.** Options:
   - (a) accept and state the limit: managed browsers only;
   - (b) members' clients (Guard and native apps) refuse to wrap keys to non-Guard browser
     devices when the policy is on, with the policy signed by the Enterprise steward key so a
     server can't forge or drop it;
   - (c) (a) now and (b) later.

   **Recommendation: (c).** (b) is real enforcement but changes the steward statement format,
   which the owner approved on 28 Nov.
7. **Firefox for Android.** Options:
   - (a) support Guard there at launch;
   - (b) later;
   - (c) never, and point to the native apps.

   **Recommendation: (b).** The native apps are the verified mobile path. Firefox Android's
   filter and storage behaviour are unproven.
8. **Unlock passphrase for Guard's key store.** Options:
   - (a) none: the browser profile is the boundary;
   - (b) optional;
   - (c) required.

   **Recommendation: (b), with Enterprise policy able to require it.** It protects a copied
   profile, at the cost of a prompt.
9. **Mismatch reports.** Options:
   - (a) local only, exportable by the user;
   - (b) sent automatically to Zentri;
   - (c) sent to the Enterprise admin's endpoint, set in managed config.

   **Recommendation: (a) plus (c).** (b) tells Zentri which origins a user visits, and a
   hostile Zentri server is one of the parties being checked.
10. **How long an old release stays valid.** Options:
    - (a) the signer sets `min_sequence` by hand at each release;
    - (b) a fixed window: the last N releases;
    - (c) a time limit: 90 days after a newer release.

    **Recommendation: (a).** Enterprise installs update on their own schedule. A security fix
    raises the floor at once.
11. **Edge and Chrome IDs, and names.** The merged specs call Guard "the Ky browser extension".
    Options:
    - (a) the product name "Zentri Guard" everywhere, with one extension ID per store, pinned
      in managed policy docs;
    - (b) separate names per browser.

    **Recommendation: (a).**

# Browser Permissions and Host Permissions Justification

Every permission and host pattern in `manifests/base.json`, `manifests/chrome.json`, `manifests/edge.json`, and `manifests/firefox.json` is listed and justified below. Any addition requires owner approval (spec §8).

## Extension CSP and surface restrictions

- `content_security_policy.extension_pages`: `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; connect-src 'self' https:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none';` — no remote code, no `eval`, no inline scripts or styles.
  - `'wasm-unsafe-eval'` lets extension pages and workers compile wasm (design §6). Only KyVerify's own packaged wasm can load: `script-src` and `connect-src` allow no other source of code, and every `.wasm` in the package is checked against `wasm/SHA256SUMS` at build time. It is in `extension_pages` only. Content scripts never get it, and no page ever runs KyVerify's wasm.
  - `connect-src 'self'` lets the key worker fetch those `.wasm` files from the package.
- `web_accessible_resources`: omitted (zero web-accessible resources so websites cannot fingerprint installation or embed extension UI pages).
- `externally_connectable`: omitted (websites cannot message the extension or trigger enrolment or permission prompts).
- Desktop Firefox only: `browser_specific_settings.gecko_android` is intentionally omitted (owner Q7). Minimum Firefox version is `128.0`, which natively supports MV3 `optional_host_permissions`.

## Permissions

| Permission | Browsers | Justification |
| --- | --- | --- |
| `activeTab` | Chrome, Edge, Firefox | Grants temporary read access to the active tab's URL only when the user clicks the Krotri Verify toolbar shield to open the pop-up, enabling one-click self-hosted origin enrolment without background tab or history access. |
| `storage` | Chrome, Edge, Firefox | Persists user-enrolled origins, monotonic `min_sequence` rollback floors, cached signed manifests (re-verified on use), local mismatch records, opt-in report preference, and daily report rate-limit counters; reads Enterprise `storage.managed`. |
| `declarativeNetRequest` | Chrome, Edge | Installs per-origin dynamic `modifyHeaders` rules that `set` (replace) `Content-Security-Policy` and `Integrity-Policy: blocked-destinations=(script)` strictly on enrolled origins that hold granted host permission, so the browser refuses unlisted scripts. |
| `webRequest` | Chrome, Edge, Firefox | On Chrome/Edge: observes requests on granted enrolled origins to bind each navigation to its active DNR policy and flag unlisted executable paths. On Firefox: enables header replacement and response body hashing on granted enrolled origins. |
| `webRequestBlocking` | Firefox | Replaces `Content-Security-Policy` and sets `Integrity-Policy` synchronously in `onHeadersReceived` on granted enrolled origins. |
| `webRequestFilterResponse` | Firefox | Calls `webRequest.filterResponseData` to SHA-384 hash every document, script, stylesheet, font, and wasm response before the page receives any byte on granted enrolled origins, substituting a safe stub on mismatch. |
| `webNavigation` | Chrome, Edge, Firefox | Resets per-document verdicts on main-frame navigation commits so verdicts never carry over across navigations, and detects navigations to enrolled origins that lack host permission. |
| `browsingData` | Chrome, Edge, Firefox | Clears service workers and HTTP cache for an enrolled origin when host permission is granted/enrolled and whenever its accepted release set changes (spec §3). |
| `notifications` | Chrome, Edge, Firefox | Displays browser-owned mismatch notifications that a hostile server page cannot draw over or suppress. |
| `offscreen` | Chrome, Edge | Owner-approved (D1, 5 Dec 2026). Opens one offscreen document, `offscreen/keys.html`, with reason `WORKERS`. It starts the key worker: the only place private keys are decrypted (design §6, "Key storage"). It takes requests from the background service worker only, and `lock` closes it. Firefox needs no permission, because its background page starts the same worker. |
| `scripting` | Chrome, Edge, Firefox | Dynamically registers the `document_start` top-frame (`allFrames: false`) content script strictly on enrolled origins that hold granted host permission, and unregisters it whenever an origin is removed or its permission is revoked. |

## Host permissions

The table describes the built-in grants in the package. The Krotri hosted grants replace the old grants rather than adding a second set. Before distributing this build, coordinate the app hostname cutover with signed releases for the new origins.

| Host pattern | Type | Browsers | Justification |
| --- | --- | --- | --- |
| `https://drive.krotri.app/*` | Required (`host_permissions`) | Chrome, Edge, Firefox | Built-in hosted Krotri Drive web origin. |
| `https://mail.krotri.app/*` | Required (`host_permissions`) | Chrome, Edge, Firefox | Built-in hosted Krotri Mail web origin. |
| `https://messages.krotri.app/*` | Required (`host_permissions`) | Chrome, Edge, Firefox | Built-in hosted Krotri Chat web origin. |
| `https://notes.krotri.app/*` | Required (`host_permissions`) | Chrome, Edge, Firefox | Built-in hosted Krotri Notes web origin. |
| `https://raw.githubusercontent.com/Busnes-app/kyverify-releases/*` | Required (`host_permissions`) | Chrome, Edge, Firefox | Public release-manifest feed separate from the app servers (transport untrusted; every envelope is verified by hybridsig + Sigsum). |
| `https://reports.krotri.app/*` | Required (`host_permissions`) | Chrome, Edge, Firefox | Dedicated report endpoint for opt-in, HPKE-sealed mismatch reports (off by default; sends only when the user explicitly opts in). |
| `https://*/*` | Optional (`optional_host_permissions`) | Chrome, Edge, Firefox (128+ MV3) | Declares eligibility to request runtime host access for user-chosen or managed self-hosted HTTPS origins. Never granted on install and never requested as a wildcard. |

## Owner step: provision the reporting pins

Before enabling hosted reporting, verify the production `reports.krotri.app` TLS public key against the owner's offline provisioning record. Add its base64 SHA-256 SPKI digest and the independently provisioned primary and backup HPKE public keys to `src/config/pins.ts` together. Verify the resulting package against the deployed endpoint, including Firefox's SPKI check. Do not reuse the old hostname's digest or take the pin from an unauthenticated network response. Until the owner provisions the keys, hosted reporting sends nothing; local and managed enterprise reporting are unchanged.

## Optional host permission discipline and lifecycle

1. **Exact-origin runtime requests only:** Krotri Verify never declares `<all_urls>` and never calls `permissions.request` with `<all_urls>`, `https://*/*`, or wildcard subdomains (`https://*.example/*`). Every runtime request targets the single exact HTTPS host (`https://<host>/*`) confirmed by the user, directly inside a click or form-submit user gesture in `ui/popup.html` or `ui/settings.html`.
2. **Pages cannot self-enrol or prompt:** Web pages have no `externally_connectable` path, `content/bridge.js` never requests permissions or sends enrolment messages, and the background controller rejects enrolment and permission-recheck messages from any sender outside Krotri Verify's own `ui/` extension pages.
3. **Fail-closed when permission is missing:** Without granted host permission, Chrome's DNR `modifyHeaders` / `webRequest` and Firefox's `webRequest` / `filterResponseData` cannot act on a self-hosted origin. Krotri Verify checks `permissions.contains` before installing rules, registering content scripts, or marking any document verified. Any enrolled origin lacking host permission displays the amber `PERM` badge and **"Can't verify: host permission not granted"** notice, never `"verified"`, and never establishes a page `MessageChannel`.
4. **Revocation cleanup:** Krotri Verify listens to `permissions.onRemoved` (and re-checks on startup). When host permission is revoked for an origin, Krotri Verify immediately disconnects any open page `MessagePort`, flips active tabs to **"Can't verify: host permission not granted"**, removes the origin's DNR rules and content-script registration, and removes revoked user-enrolled origins from `storage.local`. Removing a user-enrolled origin in Settings also calls `permissions.remove` when no other enrolled origin shares that hostname.
5. **Enterprise managed origins:** Neither Chrome/Edge (`ExtensionSettings.runtime_allowed_hosts` only overrides `runtime_blocked_hosts` and cannot grant `optional_host_permissions`) nor desktop Firefox (`ExtensionSettings` `force_installed` auto-grants static `host_permissions` only) provides a managed policy that silently pre-grants `optional_host_permissions`. See [`docs/managed-policy.md`](managed-policy.md) for the administrator setup step.

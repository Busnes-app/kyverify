# Browser Permissions and Host Permissions Justification

Every permission in `manifests/base.json`, `manifests/chrome.json`, `manifests/edge.json`, and `manifests/firefox.json` is listed and justified below. Any addition requires owner approval (spec §8).

## Extension CSP and surface restrictions

- `content_security_policy.extension_pages`: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src https:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none';` — no remote code, no `eval`, no inline scripts or styles.
- `web_accessible_resources`: omitted (zero web-accessible resources so websites cannot fingerprint installation).
- `externally_connectable`: omitted (websites cannot message the extension directly).
- Desktop Firefox only: `browser_specific_settings.gecko_android` is intentionally omitted (owner Q7).

## Permissions

| Permission | Browsers | Justification |
| --- | --- | --- |
| `activeTab` | Chrome, Edge, Firefox | Grants temporary read access to the active tab's URL only when the user clicks the Zentri Verify toolbar shield to open the pop-up, enabling one-click self-hosted origin enrolment without background tab or history access. |
| `storage` | Chrome, Edge, Firefox | Persists user-enrolled origins, monotonic `min_sequence` rollback floors, cached signed manifests (re-verified on use), local mismatch records, opt-in report preference, and daily report rate-limit counters; reads Enterprise `storage.managed`. |
| `declarativeNetRequest` | Chrome, Edge | Installs per-origin dynamic `modifyHeaders` rules that `set` (replace) `Content-Security-Policy` and `Integrity-Policy: blocked-destinations=(script)` on enrolled origins so the browser refuses unlisted scripts. |
| `webRequest` | Chrome, Edge, Firefox | On Chrome/Edge: observes requests on enrolled origins to flag unlisted executable paths. On Firefox: enables header replacement and response body hashing. |
| `webRequestBlocking` | Firefox | Replaces `Content-Security-Policy` and sets `Integrity-Policy` synchronously in `onHeadersReceived` on enrolled origins. |
| `webRequestFilterResponse` | Firefox | Calls `webRequest.filterResponseData` to SHA-384 hash every document, script, stylesheet, font, and wasm response before the page receives any byte, substituting a safe stub on mismatch. |
| `webNavigation` | Chrome, Edge, Firefox | Resets per-document verdicts on main-frame navigation commits so verdicts never carry over across navigations. |
| `browsingData` | Chrome, Edge, Firefox | Clears service workers and HTTP cache for an enrolled origin at enrolment and whenever its accepted release set changes (spec §3). |
| `notifications` | Chrome, Edge, Firefox | Displays browser-owned mismatch notifications that a hostile server page cannot draw over or suppress. |
| `scripting` | Chrome, Edge, Firefox | Dynamically registers the `document_start` top-frame (`allFrames: false`) content script strictly on enrolled origins and nowhere else. |

## Host permissions

| Host pattern | Type | Justification |
| --- | --- | --- |
| `https://drive.zentri.me/*` | Required | Built-in hosted Zentri KyDrive web origin. |
| `https://mail.zentri.me/*` | Required | Built-in hosted Zentri KyPost web origin. |
| `https://messages.zentri.me/*` | Required | Built-in hosted Zentri KyMessages web origin. |
| `https://notes.zentri.me/*` | Required | Built-in hosted Zentri KyNotes web origin. |
| `https://raw.githubusercontent.com/Busnes-app/kyverify-releases/*` | Required | Public release-manifest feed separate from the app servers (transport untrusted; every envelope is verified by hybridsig + Sigsum). |
| `https://reports.zentri.me/*` | Required | Dedicated report endpoint for opt-in, HPKE-sealed mismatch reports (off by default; sends only when the user explicitly opts in). |
| `https://*/*` | Optional (`optional_host_permissions`) | Requested only for the specific origin a user explicitly enrols as a self-hosted Ky install in Zentri Verify's UI. Never granted on install. |

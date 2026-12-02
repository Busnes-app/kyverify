# Web App Notice and Detection Contract (v1)

This document defines the Phase 1 protocol between Ky web apps (`kydrive-web`, `kypost-web`, `kymessages-web`, `kynotes-web`) and **Zentri.me Verify** (`kyverify`).

## Trust model

The authoritative verdict lives in Zentri.me Verify's browser-owned UI (toolbar shield, pop-up, and browser notifications). A web page can draw any text, so in-page copy always directs users to check the toolbar shield.

- Non-enrolled origins never receive a content script or any signal.
- Zentri.me Verify declares no `web_accessible_resources` and no `externally_connectable` for web origins.
- On an enrolled origin, the isolated-world content script runs at `document_start` in the top frame only (`allFrames: false`).
- Because Chrome and Edge enforce `Integrity-Policy: blocked-destinations=(script)`, every `<script>` element in a verified web app must carry both `integrity="sha384-..."` and `crossorigin="anonymous"` so the browser checks SRI before execution.

## Handshake

1. After loading, the top-frame web app generates a fresh random nonce matching `^[A-Za-z0-9_-]{16,64}$` and sends one message to itself:

   ```js
   window.postMessage(
     { type: "kyverify:hello", protocolVersion: 1, nonce },
     window.location.origin,
   );
   ```

2. Zentri.me Verify's content script verifies `event.source === window`, `event.origin === window.location.origin`, `window === window.top`, and asks the background context whether this exact document (`sender.id`, `sender.frameId === 0`, `sender.origin`, `sender.documentId`) has verdict `verified`.
3. **Only if verified**, Zentri.me Verify creates a `MessageChannel`, keeps `port1`, and transfers `port2` back to the page:

   ```js
   {
     type: "kyverify:ready",
     protocolVersion: 1,
     nonce,
     status: {
       verified: true,
       browser: "firefox" | "chrome" | "edge",
       app: "kydrive-web" | "kypost-web" | "kymessages-web" | "kynotes-web",
       version: "2026.12.1",
       channel: "stable" | "beta",
       sequence: 42,
       commit: "<40-hex>",
       noticeCopy: "Verified by Zentri.me Verify. Check the shield in your toolbar.",
       chromeHtmlCssLimit: false
     }
   }
   ```

4. If Zentri.me Verify is absent, the origin is not enrolled, or the document failed verification, no reply is sent. The web app keeps showing the "code not verified" notice.

## Port verbs (Phase 1)

Subsequent status checks travel exclusively on the transferred `MessagePort` (capped at 4 KiB per message, rate-limited per tab and verb). Every message re-verifies the exact document verdict in the background.

Request:

```json
{"id": "req-1", "verb": "get-status"}
```

Response:

```json
{"id": "req-1", "ok": true, "status": {"verified": true}}
```

No key material or crypto verb exists on this interface in Phase 1.

## Required product copy

| Condition | Exact copy |
| --- | --- |
| Not verified (hosted Zentri.me origin) | `Code not verified: you're trusting Zentri.me's servers for this page.` |
| Not verified (self-hosted origin) | `Code not verified: you're trusting this server for this page.` |
| Verified (Firefox) | `Verified by Zentri.me Verify. Check the shield in your toolbar.` |
| Verified (Chrome or Edge) | `Scripts verified by Zentri.me Verify. Check the shield in your toolbar.` |
| `require_kyverify` active and unverified | `Your organisation requires Zentri.me Verify to open encrypted content.` |

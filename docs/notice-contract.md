# Web App Notice and Detection Contract (v1)

This document defines the Phase 1 protocol between Ky web apps (`kydrive-web`, `kypost-web`, `kymessages-web`, `kynotes-web`) and **Krotri Verify** (`kyverify`).

## Trust model

The authoritative verdict lives in Krotri Verify's browser-owned UI (toolbar shield, pop-up, and browser notifications). A web page can draw any text, so its "Code verified" or "Scripts verified" line proves nothing by itself: the toolbar shield is what counts.

- Non-enrolled origins never receive a content script or any signal.
- Krotri Verify declares no `web_accessible_resources` and no `externally_connectable` for web origins.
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

2. Krotri Verify's content script verifies `event.source === window`, `event.origin === window.location.origin`, `window === window.top`, and asks the background context whether this exact document (`sender.id`, `sender.frameId === 0`, `sender.origin`, `sender.documentId`) has verdict `verified`.
3. **Only if verified**, Krotri Verify creates a `MessageChannel`, keeps `port1`, and transfers `port2` back to the page:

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
       noticeCopy: "Code verified. Check the shield in your toolbar.", // Chrome and Edge: see the copy table
       chromeHtmlCssLimit: false
     }
   }
   ```

4. If Krotri Verify is absent, the origin is not enrolled, or the document failed verification, no reply is sent. The web app shows no notice: an unverified page looks like any page without Krotri Verify. Each app explains in its encryption settings what a browser user trusts.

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
| Not verified | No notice. |
| Verified (Firefox) | `Code verified. Check the shield in your toolbar.` |
| Verified (Chrome or Edge, scripts only) | `Scripts verified. Check the shield in your toolbar.` |
| `require_kyverify` active and unverified | `Your organisation requires Krotri Verify to open encrypted content.` |

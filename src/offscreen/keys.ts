/**
 * Chrome and Edge: the offscreen document that owns the key worker (design §6). It takes
 * requests from KyVerify's background service worker only. A content script's or an extension
 * page's runtime message reaches this listener too, and is refused.
 */

import { getExtensionApi } from "../background/api.js";
import { KEYCORE_TARGET } from "../keys/handler.js";
import { KeyWorkerHost } from "../keys/host.js";

const api = getExtensionApi();
const host = new KeyWorkerHost(api.runtime.getURL("keys/worker.js"));
const background = api.runtime.getURL("background.js");

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (typeof msg !== "object" || msg === null || (msg as { target?: unknown }).target !== KEYCORE_TARGET) {
    return false;
  }
  if (sender.id !== api.runtime.id || sender.url !== background || sender.tab !== undefined) {
    sendResponse({ ok: false, error: "forbidden" });
    return false;
  }
  void host.call((msg as { request?: unknown }).request).then(sendResponse);
  return true;
});

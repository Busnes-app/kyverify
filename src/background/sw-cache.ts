/**
 * Service worker and HTTP cache clearing + dynamic content-script registration
 * strictly limited to enrolled origins (spec §3, §4, §9).
 */

import type { EnrolledOrigin } from "../config/origins.js";
import type { WebExtensionApi } from "../env/webextension.d.ts";

const CONTENT_SCRIPT_ID = "kyverify-enrolled-bridge";

/**
 * Remove any pre-existing service workers and HTTP cache entries for the given
 * origin(s) so cached responses saved before CSP rules cannot bypass verification.
 */
export async function clearOriginServiceWorkersAndCache(
  api: WebExtensionApi,
  origins: readonly string[],
): Promise<void> {
  if (api.browsingData === undefined || origins.length === 0) {
    return;
  }
  try {
    await api.browsingData.remove(
      { origins: [...origins] },
      { serviceWorkers: true, cache: true },
    );
  } catch {
    // Some browsers/profiles may reject browsingData.remove for unreachable origins;
    // the document_start serviceWorker.controller check acts as defense-in-depth.
  }
}

/**
 * Register the isolated-world document_start content script ONLY on enrolled
 * origins, top frame only (allFrames: false). Non-enrolled sites receive nothing.
 */
export async function syncEnrolledContentScripts(
  api: WebExtensionApi,
  enrolledOrigins: ReadonlyMap<string, EnrolledOrigin>,
): Promise<void> {
  if (api.scripting === undefined) {
    return;
  }
  const existing = await api.scripting.getRegisteredContentScripts();
  const hasExisting = existing.some((s) => s.id === CONTENT_SCRIPT_ID);
  if (hasExisting) {
    await api.scripting.unregisterContentScripts({ ids: [CONTENT_SCRIPT_ID] });
  }

  const matches = [...enrolledOrigins.keys()].sort().map((origin) => `${origin}/*`);
  if (matches.length === 0) {
    return;
  }

  await api.scripting.registerContentScripts([
    {
      id: CONTENT_SCRIPT_ID,
      matches,
      js: ["content/bridge.js"],
      runAt: "document_start",
      allFrames: false,
      persistAcrossSessions: true,
    },
  ]);
}

/**
 * Service worker and HTTP cache clearing + dynamic content-script registration
 * strictly limited to enrolled origins (spec §3, §4, §9).
 */

import { originToMatchPattern, type EnrolledOrigin } from "../config/origins.js";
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
 * origins. Non-enrolled sites receive nothing. It runs in every frame of an enrolled
 * origin, and on Chrome also in the about:blank frames those documents create
 * (matchOriginAsFallback), so a CSP violation in a second realm turns the tab red
 * (spec §11 "Substituted page"). Only the top frame does the handshake (bridge.ts).
 *
 * Strips non-default ports when building WebExtension match patterns (ports are
 * invalid in match patterns; exact origin+port binding is enforced in background).
 * Validates replacement patterns before unregistering the active script.
 */
export async function syncEnrolledContentScripts(
  api: WebExtensionApi,
  enrolledOrigins: ReadonlyMap<string, EnrolledOrigin>,
  isFirefox = false,
): Promise<void> {
  if (api.scripting === undefined) {
    return;
  }

  const patternSet = new Set<string>();
  for (const origin of enrolledOrigins.keys()) {
    const pattern = originToMatchPattern(origin);
    if (pattern !== null) {
      patternSet.add(pattern);
    }
  }
  const matches = [...patternSet].sort();

  const existing = await api.scripting.getRegisteredContentScripts();
  const prevScript = existing.find((s) => s.id === CONTENT_SCRIPT_ID);

  if (matches.length === 0) {
    if (prevScript !== undefined) {
      await api.scripting.unregisterContentScripts({ ids: [CONTENT_SCRIPT_ID] });
    }
    return;
  }

  const replacement = {
    id: CONTENT_SCRIPT_ID,
    matches,
    js: ["content/bridge.js"],
    runAt: "document_start" as const,
    allFrames: true,
    // Firefox support for matchOriginAsFallback in registered scripts is unproven; its
    // body hashing covers what about:blank frames could load there.
    ...(isFirefox ? {} : { matchOriginAsFallback: true }),
    persistAcrossSessions: true,
  };

  if (prevScript !== undefined) {
    await api.scripting.unregisterContentScripts({ ids: [CONTENT_SCRIPT_ID] });
  }
  try {
    await api.scripting.registerContentScripts([replacement]);
  } catch (err) {
    // Restore previous working registration if replacement fails.
    if (prevScript !== undefined) {
      try {
        await api.scripting.registerContentScripts([prevScript]);
      } catch {
        // Best-effort restore.
      }
    }
    throw err;
  }
}

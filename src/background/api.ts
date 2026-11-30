/**
 * Thin WebExtension MV3 API accessor and browser kind/version detection.
 * Works identically on Chrome, Edge, and desktop Firefox.
 */

import type { SupportedBrowserKind } from "../core/copy.js";
import { extractMajorVersion } from "../core/report.js";
import type { WebExtensionApi } from "../env/webextension.d.ts";

interface ExtensionGlobal {
  readonly browser?: WebExtensionApi;
  readonly chrome?: WebExtensionApi;
}

export function getExtensionApi(): WebExtensionApi {
  const g = globalThis as unknown as ExtensionGlobal;
  if (g.browser !== undefined) {
    return g.browser;
  }
  if (g.chrome !== undefined) {
    return g.chrome;
  }
  throw new Error("kyverify: WebExtension API is unavailable in this environment");
}

export function detectBrowserInfo(userAgent: string = globalThis.navigator?.userAgent ?? ""): {
  readonly name: SupportedBrowserKind;
  readonly majorVersion: string;
} {
  const firefoxMatch = /Firefox\/(\d+(?:\.\d+)?)/.exec(userAgent);
  if (firefoxMatch !== null && firefoxMatch[1] !== undefined) {
    return { name: "firefox", majorVersion: extractMajorVersion(firefoxMatch[1]) };
  }
  const edgeMatch = /Edg\/(\d+(?:\.\d+)?)/.exec(userAgent);
  if (edgeMatch !== null && edgeMatch[1] !== undefined) {
    return { name: "edge", majorVersion: extractMajorVersion(edgeMatch[1]) };
  }
  const chromeMatch = /Chrome\/(\d+(?:\.\d+)?)/.exec(userAgent);
  if (chromeMatch !== null && chromeMatch[1] !== undefined) {
    return { name: "chrome", majorVersion: extractMajorVersion(chromeMatch[1]) };
  }
  return { name: "chrome", majorVersion: "0" };
}

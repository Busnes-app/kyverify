/**
 * Toolbar shield icon, badge, and browser mismatch notifications (spec §3, §4).
 *
 * The toolbar UI and browser notifications are browser-owned chrome that no
 * web page can draw over or forge.
 */

import type { DocumentVerdictState } from "../core/boundary.js";
import { DISPLAY_NAME, PERMISSION_MISSING_TITLE } from "../core/copy.js";
import type { WebExtensionApi } from "../env/webextension.d.ts";

export type ShieldTone = "grey" | "green" | "amber" | "red";

function iconPaths(tone: ShieldTone): Record<string, string> {
  return {
    "16": `icons/shield-${tone}-16.png`,
    "32": `icons/shield-${tone}-32.png`,
  };
}

export async function updateTabBadge(
  api: WebExtensionApi,
  tabId: number,
  verdict: DocumentVerdictState | null,
): Promise<void> {
  if (tabId < 0) {
    return;
  }

  try {
    if (verdict === null || verdict.kind === "unknown") {
      await api.action.setIcon({ tabId, path: iconPaths("grey") });
      await api.action.setBadgeText({ tabId, text: "" });
      await api.action.setTitle({ tabId, title: `${DISPLAY_NAME}: Not enrolled` });
      return;
    }

    switch (verdict.kind) {
      case "verified": {
        await api.action.setIcon({ tabId, path: iconPaths("green") });
        await api.action.setBadgeText({ tabId, text: "OK" });
        await api.action.setBadgeBackgroundColor({ tabId, color: "#1B7A43" });
        await api.action.setTitle({
          tabId,
          title: `${DISPLAY_NAME}: Verified (${verdict.app} ${verdict.version})`,
        });
        return;
      }
      case "outdated-release": {
        await api.action.setIcon({ tabId, path: iconPaths("amber") });
        await api.action.setBadgeText({ tabId, text: "OLD" });
        await api.action.setBadgeBackgroundColor({ tabId, color: "#B85C00" });
        await api.action.setTitle({
          tabId,
          title: `${DISPLAY_NAME}: Release below minimum sequence (${verdict.sequence} < ${verdict.effectiveFloor})`,
        });
        return;
      }
      case "permission-missing": {
        await api.action.setIcon({ tabId, path: iconPaths("amber") });
        await api.action.setBadgeText({ tabId, text: "PERM" });
        await api.action.setBadgeBackgroundColor({ tabId, color: "#B85C00" });
        await api.action.setTitle({
          tabId,
          title: PERMISSION_MISSING_TITLE,
        });
        return;
      }
      case "mismatch": {
        await api.action.setIcon({ tabId, path: iconPaths("red") });
        await api.action.setBadgeText({ tabId, text: "!" });
        await api.action.setBadgeBackgroundColor({ tabId, color: "#C62828" });
        await api.action.setTitle({
          tabId,
          title: `${DISPLAY_NAME}: Verification failed (${verdict.mismatchKind})`,
        });
        return;
      }
      default: {
        const _exhaustive: never = verdict;
        return _exhaustive;
      }
    }
  } catch {
    // Tabs may close while async verification or floor propagation is in flight;
    // badge update failures must never interrupt enforcement updates.
  }
}

export const MISMATCH_NOTIFICATION_PREFIX = "kyverify-mismatch:";

export async function showMismatchNotification(
  api: WebExtensionApi,
  recordId: string,
  origin: string,
  mismatchKind: string,
): Promise<void> {
  if (api.notifications === undefined) {
    return;
  }
  try {
    await api.notifications.create(`${MISMATCH_NOTIFICATION_PREFIX}${recordId}`, {
      type: "basic",
      iconUrl: "icons/shield-red-128.png",
      title: `${DISPLAY_NAME}: Code verification failed`,
      message: `Blocked unverified code on ${origin} (${mismatchKind}). Click to inspect details.`,
    });
  } catch {
    // Notifications may be disabled at the OS level; badge remains red.
  }
}

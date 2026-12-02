/**
 * Exact user-facing product copy from spec §4 ("Product copy").
 * Names come from ky-ui (src/config/brand.ts); never hard-code them here.
 */

import { PRODUCT_NAME, SUITE_NAME } from "../config/brand.js";
import { isBuiltinHostedOrigin, KY_APP_LABELS, type KyAppId } from "../config/origins.js";

export type SupportedBrowserKind = "chrome" | "edge" | "firefox";

export const DISPLAY_NAME = PRODUCT_NAME;

export const CHROME_EDGE_FIRST_RUN_LIMIT_COPY =
  `On Chrome and Edge, ${PRODUCT_NAME} checks scripts, but not HTML and CSS.`;

export const REQUIRE_KYVERIFY_BLOCK_COPY =
  `Your organisation requires ${PRODUCT_NAME} to open encrypted content.`;

export const MISMATCH_ZENTRI_PROMPT_HEADING = `Send this report to ${SUITE_NAME} security?`;

export const MISMATCH_ZENTRI_PROMPT_BODY =
  `This sends only what's shown below: the site, the release, the file hashes that didn't match, and your ${PRODUCT_NAME} and browser versions. No account, no cookies, no page content.`;

export const MISMATCH_ZENTRI_SENT_COPY = `Report sent to ${SUITE_NAME} security. A copy stays here.`;

export const MISMATCH_ZENTRI_RATE_LIMITED_COPY =
  `Report saved here. ${PRODUCT_NAME} sends at most five reports a day.`;

export const SETTINGS_ZENTRI_MANAGED_OFF_COPY = "Your organisation has turned this off.";

export const PERMISSION_MISSING_HEADING = "Can't verify: host permission not granted";

export const PERMISSION_MISSING_COPY =
  `${PRODUCT_NAME} does not have browser host permission for this origin, so it cannot enforce or verify page code. Grant host permission for this origin and reload the tab.`;

export const PERMISSION_MISSING_TITLE =
  `${PRODUCT_NAME}: Can't verify — host permission not granted`;

export function getNotVerifiedNoticeCopy(origin: string): string {
  if (isBuiltinHostedOrigin(origin)) {
    return `Code not verified: you're trusting ${SUITE_NAME}'s servers for this page.`;
  }
  return "Code not verified: you're trusting this server for this page.";
}

export function getVerifiedNoticeCopy(browserKind: SupportedBrowserKind): string {
  if (browserKind === "firefox") {
    return `Verified by ${PRODUCT_NAME}. Check the shield in your toolbar.`;
  }
  return `Scripts verified by ${PRODUCT_NAME}. Check the shield in your toolbar.`;
}

export function getPopupVerifiedCopy(params: {
  readonly browserKind: SupportedBrowserKind;
  readonly app: KyAppId;
  readonly version: string;
}): string {
  const appLabel = KY_APP_LABELS[params.app];
  if (params.browserKind === "firefox") {
    return `This page's code, layout and styles match release ${params.version} of ${appLabel}, signed and publicly logged.`;
  }
  return `This page's scripts match release ${params.version} of ${appLabel}, signed and publicly logged. Chrome and Edge don't let ${PRODUCT_NAME} check the page's HTML and CSS. The server could still change the page's text and layout, and anything you type into the page goes to the server. Your keys never leave ${PRODUCT_NAME}.`;
}

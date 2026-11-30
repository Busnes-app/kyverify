/**
 * Chrome and Edge declarativeNetRequest (DNR) rule manager (spec §3).
 *
 * For every enrolled origin, installs a dynamic modifyHeaders rule that SETS
 * (replaces) two response headers on main_frame and sub_frame:
 * - Content-Security-Policy: the verified release manifest's strict CSP
 *   (or LOCKDOWN_CSP when no valid release is available — fail closed).
 * - Integrity-Policy: blocked-destinations=(script)
 */

import type { EnrolledOrigin } from "../config/origins.js";
import {
  buildEnforcedCsp,
  INTEGRITY_POLICY_HEADER_NAME,
  INTEGRITY_POLICY_HEADER_VALUE,
  LOCKDOWN_CSP,
} from "../core/csp.js";
import type { VerifiedRelease } from "../core/manifest.js";
import type { DnrRule, WebExtensionApi } from "../env/webextension.d.ts";

const DNR_RULE_BASE_ID = 1000;

/**
 * Pure builder for deterministic DNR rules (tested directly in unit tests).
 */
export function buildDnrRulesForOrigins(params: {
  readonly enrolledOrigins: ReadonlyMap<string, EnrolledOrigin>;
  readonly verifiedByOrigin: ReadonlyMap<string, readonly VerifiedRelease[]>;
}): DnrRule[] {
  const sortedOrigins = [...params.enrolledOrigins.values()].sort((a, b) =>
    a.origin.localeCompare(b.origin),
  );

  const rules: DnrRule[] = [];
  let nextId = DNR_RULE_BASE_ID;

  for (const enrolled of sortedOrigins) {
    const verified = (params.verifiedByOrigin.get(enrolled.origin) ?? []).filter(
      (v) => v.manifest.app === enrolled.app && v.manifest.channel === enrolled.channel,
    );
    const csp =
      verified.length > 0
        ? buildEnforcedCsp(
            verified.map((v) => ({
              normalizedCsp: v.normalizedCsp,
              scriptHashes: v.scriptHashes,
            })),
          )
        : LOCKDOWN_CSP;

    const url = new URL(enrolled.origin);
    // Exact origin urlFilter with anchor `|` so subdomains/ports never collide.
    const urlFilter = `|${url.origin}/`;

    rules.push({
      id: nextId,
      priority: 100,
      action: {
        type: "modifyHeaders",
        responseHeaders: [
          {
            header: "Content-Security-Policy",
            operation: "set",
            value: csp,
          },
          {
            header: INTEGRITY_POLICY_HEADER_NAME,
            operation: "set",
            value: INTEGRITY_POLICY_HEADER_VALUE,
          },
        ],
      },
      condition: {
        urlFilter,
        resourceTypes: ["main_frame", "sub_frame"],
      },
    });
    nextId += 1;
  }

  return rules;
}

export interface InstalledOriginDnrEntry {
  readonly app: EnrolledOrigin["app"];
  readonly channel: EnrolledOrigin["channel"];
  readonly permittedSequences: readonly number[];
}

export interface InstalledDnrSnapshot {
  readonly byOrigin: ReadonlyMap<string, InstalledOriginDnrEntry>;
}

export async function syncDnrRules(params: {
  readonly api: WebExtensionApi;
  readonly enrolledOrigins: ReadonlyMap<string, EnrolledOrigin>;
  readonly verifiedByOrigin: ReadonlyMap<string, readonly VerifiedRelease[]>;
}): Promise<InstalledDnrSnapshot> {
  // Capture an immutable snapshot BEFORE any async browser API calls so the
  // returned installed-policy metadata always matches the exact rules passed
  // to updateDynamicRules, even if caller state mutates while awaiting.
  const snapshotOrigins = new Map<string, EnrolledOrigin>(params.enrolledOrigins);
  const snapshotVerified = new Map<string, readonly VerifiedRelease[]>();
  const byOrigin = new Map<string, InstalledOriginDnrEntry>();

  for (const [origin, enrolled] of snapshotOrigins.entries()) {
    const releases = (params.verifiedByOrigin.get(origin) ?? []).filter(
      (r) => r.manifest.app === enrolled.app && r.manifest.channel === enrolled.channel,
    );
    snapshotVerified.set(origin, releases);
    const uniqueSeqs = [...new Set(releases.map((r) => r.manifest.sequence))].sort((a, b) => b - a);
    byOrigin.set(origin, {
      app: enrolled.app,
      channel: enrolled.channel,
      permittedSequences: uniqueSeqs,
    });
  }

  const dnr = params.api.declarativeNetRequest;
  if (dnr === undefined) {
    return { byOrigin };
  }

  const existing = await dnr.getDynamicRules();
  const removeRuleIds = existing.map((r) => r.id);
  const addRules = buildDnrRulesForOrigins({
    enrolledOrigins: snapshotOrigins,
    verifiedByOrigin: snapshotVerified,
  });

  await dnr.updateDynamicRules({
    removeRuleIds,
    addRules,
  });

  return { byOrigin };
}

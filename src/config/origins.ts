/**
 * Ky web app identifiers, built-in hosted Zentri.me origins, and strict HTTPS
 * origin normalization.
 */

import { hasControlChars } from "../core/bytes.js";
import { productTitle } from "./brand.js";

export const KY_APPS = [
  "kydrive-web",
  "kypost-web",
  "kymessages-web",
  "kynotes-web",
] as const;

export type KyAppId = (typeof KY_APPS)[number];

export const KY_APP_LABELS: Readonly<Record<KyAppId, string>> = {
  "kydrive-web": `${productTitle("kydrive")} web`,
  "kypost-web": `${productTitle("kypost")} web`,
  "kymessages-web": `${productTitle("kymessage")} web`,
  "kynotes-web": `${productTitle("kynotes")} web`,
};

export const RELEASE_CHANNELS = ["stable", "beta"] as const;
export type ReleaseChannel = (typeof RELEASE_CHANNELS)[number];

export type EnrollmentSource = "builtin" | "managed" | "user";

export interface EnrolledOrigin {
  readonly origin: string;
  readonly app: KyAppId;
  readonly channel: ReleaseChannel;
  readonly source: EnrollmentSource;
}

/**
 * Built-in origins for the hosted Zentri.me service (spec §1, §4).
 * The suite name appears in user-facing "not verified" copy only on these origins,
 * and steward operations are refused on all of them (spec §6).
 */
export const BUILTIN_HOSTED_ORIGINS: readonly EnrolledOrigin[] = [
  {
    origin: "https://drive.zentri.me",
    app: "kydrive-web",
    channel: "stable",
    source: "builtin",
  },
  {
    origin: "https://mail.zentri.me",
    app: "kypost-web",
    channel: "stable",
    source: "builtin",
  },
  {
    origin: "https://messages.zentri.me",
    app: "kymessages-web",
    channel: "stable",
    source: "builtin",
  },
  {
    origin: "https://notes.zentri.me",
    app: "kynotes-web",
    channel: "stable",
    source: "builtin",
  },
];

const BUILTIN_ORIGIN_SET = new Set<string>(BUILTIN_HOSTED_ORIGINS.map((o) => o.origin));

export function isKyAppId(value: unknown): value is KyAppId {
  return typeof value === "string" && (KY_APPS as readonly string[]).includes(value);
}

export function isReleaseChannel(value: unknown): value is ReleaseChannel {
  return typeof value === "string" && (RELEASE_CHANNELS as readonly string[]).includes(value);
}

/**
 * Normalize and validate an HTTPS origin (scheme + host + optional non-default port).
 * Rejects non-HTTPS schemes, userinfo, non-root paths, query strings, fragments,
 * control characters, and opaque origins.
 */
export function normalizeHttpsOrigin(raw: string): string | null {
  if (raw.length === 0 || raw.length > 256) {
    return null;
  }
  if (/\s/.test(raw) || hasControlChars(raw)) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") {
    return null;
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return null;
  }
  if (parsed.pathname !== "/" || parsed.search !== "" || parsed.hash !== "") {
    return null;
  }
  if (
    parsed.origin === "null" ||
    parsed.hostname.length === 0 ||
    parsed.hostname.includes("*")
  ) {
    return null;
  }
  return parsed.origin;
}

/**
 * Maximum URL length permitted for verified navigations and asset loads.
 * Longer URLs on enrolled origins MUST NOT bypass enforcement: extractHttpsOrigin
 * still resolves the origin so headers and blocking stubs stay enforced.
 */
export const MAX_VERIFIED_URL_LENGTH = 4096;

/**
 * Extract the normalized HTTPS origin from a full URL of ANY length.
 * Parses only the scheme + authority prefix (bounded to 512 chars) so an
 * oversized path, query, or fragment can never cause an enrolled origin to
 * bypass verification.
 */
export function extractHttpsOrigin(rawUrl: string): string | null {
  if (!rawUrl.startsWith("https://")) {
    return null;
  }
  const rest = rawUrl.slice("https://".length);
  let authorityEnd = rest.length;
  for (const sep of ["/", "?", "#"]) {
    const idx = rest.indexOf(sep);
    if (idx >= 0 && idx < authorityEnd) {
      authorityEnd = idx;
    }
  }
  if (authorityEnd === 0 || authorityEnd > 512) {
    return null;
  }
  const authority = rest.slice(0, authorityEnd);
  if (authority.includes("@") || /\s/.test(authority) || hasControlChars(authority)) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(`https://${authority}/`);
  } catch {
    return null;
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.origin === "null" ||
    parsed.hostname.length === 0 ||
    parsed.hostname.includes("*")
  ) {
    return null;
  }
  return parsed.origin;
}

export function isBuiltinHostedOrigin(origin: string): boolean {
  return BUILTIN_ORIGIN_SET.has(origin);
}

/**
 * Convert an exact HTTPS origin (which may include a non-default port such as
 * https://drive.example.com:8443) into a valid WebExtension match pattern
 * (https://drive.example.com/*). WebExtension match patterns forbid explicit
 * ports; exact origin+port binding is enforced separately at runtime.
 */
export function originToMatchPattern(httpsOrigin: string): string | null {
  const normalized = normalizeHttpsOrigin(httpsOrigin);
  if (normalized === null) {
    return null;
  }
  const parsed = new URL(normalized);
  if (parsed.hostname.length === 0 || parsed.hostname.includes("*")) {
    return null;
  }
  return `https://${parsed.hostname}/*`;
}

/**
 * Merge built-in, managed, and user-enrolled origins with deterministic precedence:
 * built-in hosted origins cannot be shadowed; managed origins take precedence over user entries.
 */
export function resolveEnrolledOrigins(
  managed: readonly EnrolledOrigin[],
  user: readonly EnrolledOrigin[],
): Map<string, EnrolledOrigin> {
  const result = new Map<string, EnrolledOrigin>();
  for (const entry of user) {
    result.set(entry.origin, entry);
  }
  for (const entry of managed) {
    result.set(entry.origin, entry);
  }
  for (const entry of BUILTIN_HOSTED_ORIGINS) {
    result.set(entry.origin, entry);
  }
  return result;
}

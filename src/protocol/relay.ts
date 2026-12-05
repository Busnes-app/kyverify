/**
 * The background's requests to a verified KyDrive page's API, sent through the top-frame
 * content script (design §6). KyDrive accepts vault devices only from its own origin, and a
 * content script's fetch carries the page's origin, so KyDrive needs no change for KyVerify.
 *
 * The content script carries only what the background built: requests the key worker signed
 * and their ciphertext replies. It runs nothing the page sends, and the page's own script, in
 * another JavaScript world, can't see these requests.
 */

export const RELAY_FETCH = "kyverify:bg:fetch";
export const RELAY_PAGE_KEY = "kyverify:bg:page-vault-key";

/** The largest reply body the relay returns: link replies are a few KiB. */
export const RELAY_MAX_BODY = 1 << 20;

export interface RelayFetch {
  readonly type: typeof RELAY_FETCH;
  /** The verified origin the background checked; the content script refuses any other page. */
  readonly origin: string;
  readonly method: "GET" | "POST" | "PUT" | "DELETE";
  /** Same-origin API path, with an optional query. */
  readonly path: string;
  readonly headers: Readonly<Record<string, string>>;
  /** Base64 request body. */
  readonly body?: string;
  /** Send the page's session cookie, and its CSRF token on a write. */
  readonly session: boolean;
}

export interface RelayPageKey {
  readonly type: typeof RELAY_PAGE_KEY;
  readonly origin: string;
  readonly user: string;
  /** Delete the page's own sealed vault key for user. */
  readonly clear: boolean;
}

export type RelayReply =
  | { readonly ok: true; readonly status: number; readonly body: string }
  | { readonly ok: true; readonly present: boolean }
  | { readonly ok: false };

const METHODS = new Set(["GET", "POST", "PUT", "DELETE"]);
export const RELAY_PATH_RE = /^\/api\/[A-Za-z0-9._~%/-]{1,512}(\?[A-Za-z0-9._~%=&-]{0,512})?$/;
const HEADER_RE = /^(authorization|content-type|kydrive-[a-z0-9-]{1,40})$/;
const VALUE_RE = /^[\x20-\x7e]{0,8192}$/;
const USER_RE = /^[\x21-\x7e]{1,256}$/;
const ORIGIN_RE = /^https:\/\/[a-z0-9.-]{1,253}(:\d{1,5})?$/;

function plain(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

export function parseRelayFetch(raw: unknown): RelayFetch | null {
  if (!plain(raw) || raw["type"] !== RELAY_FETCH) return null;
  const { origin, method, path, headers, body, session } = raw;
  if (typeof origin !== "string" || !ORIGIN_RE.test(origin)) return null;
  if (typeof method !== "string" || !METHODS.has(method)) return null;
  if (typeof path !== "string" || !RELAY_PATH_RE.test(path) || path.includes("..")) return null;
  if (typeof session !== "boolean" || !plain(headers)) return null;
  const h: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (!HEADER_RE.test(k.toLowerCase()) || typeof v !== "string" || !VALUE_RE.test(v)) return null;
    h[k] = v;
  }
  if (body !== undefined && (typeof body !== "string" || body.length > 4 * RELAY_MAX_BODY)) return null;
  return {
    type: RELAY_FETCH,
    origin,
    method: method as RelayFetch["method"],
    path,
    headers: h,
    ...(body !== undefined ? { body } : {}),
    session,
  };
}

export function parseRelayPageKey(raw: unknown): RelayPageKey | null {
  if (!plain(raw) || raw["type"] !== RELAY_PAGE_KEY) return null;
  const { origin, user, clear } = raw;
  if (typeof origin !== "string" || !ORIGIN_RE.test(origin)) return null;
  if (typeof user !== "string" || !USER_RE.test(user) || typeof clear !== "boolean") return null;
  return { type: RELAY_PAGE_KEY, origin, user, clear };
}

/** Only KyVerify's background may drive the relay: not a page, a content script or a UI page. */
export function isBackgroundSender(
  sender: { readonly id?: string; readonly url?: string; readonly tab?: unknown },
  runtimeId: string,
  backgroundUrls: readonly string[],
): boolean {
  return sender.id === runtimeId && sender.tab === undefined && typeof sender.url === "string" && backgroundUrls.includes(sender.url);
}

/** The page's own vault key names in its localStorage (kydrive web/src/vault/client.ts). */
export function pageVaultKeyNames(user: string): readonly string[] {
  return [`kydrive-vault-key:${user}`, `kydrive-vault-recovery-pending:${user}`];
}

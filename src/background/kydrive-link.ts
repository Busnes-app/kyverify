/**
 * Links KyVerify as a KyDrive vault device (design §6, "Key storage"; kydrive
 * vault-browser-extension spec, "Device link and editing"). KyVerify's link page drives it; a
 * page can't. The steps follow KyDrive's own browser client (kydrive web/src/vault/client.ts):
 *
 * 1. With the page's signed-in session, approve a `vault-browser` link for a PKCE challenge
 *    only KyVerify knows (KyDrive asks for a recent "confirm it's you").
 * 2. Redeem the code with the verifier and a device key made in the key worker.
 * 3. Show the account and wait for the user to confirm it.
 * 4. New account: make its vault key, enroll it and register a recovery key (shown once).
 *    Existing account: open its recovery copy with the recovery key.
 * 5. Offer to remove the page-held device in this browser; KyVerify never imports its key.
 *
 * Every request goes through the verified tab's content script (protocol/relay.ts).
 */

import { PRODUCT_NAME } from "../config/brand.js";
import { base64ToBytes, bytesToBase64, bytesToBase64Url, bytesToHex, hasControlChars, randomBytes, sha256, utf8ToBytes } from "../core/bytes.js";
import type { KeyResponse } from "../keys/handler.js";
import { parseVaultPublicKey, type VaultPublicKey } from "../keys/kydrive.js";
import { RELAY_FETCH, RELAY_PAGE_KEY, type RelayFetch, type RelayPageKey } from "../protocol/relay.js";

export interface KyDriveLinkDeps {
  keyCore(request: Record<string, unknown>): Promise<KeyResponse>;
  relay(tabId: number, msg: RelayFetch | RelayPageKey): Promise<unknown>;
  /** The tab's origin while its top document is a verified KyDrive release, else null. */
  verifiedOrigin(tabId: number): string | null;
}

export type LinkResult = ({ readonly ok: true } & Record<string, unknown>) | { readonly ok: false; readonly error: string; readonly [k: string]: unknown };

interface Pending {
  readonly origin: string;
  readonly account: string;
  readonly existing: boolean;
}

class LinkError extends Error {
  constructor(
    readonly code: string,
    readonly extra: Record<string, unknown> = {},
  ) {
    super(code);
  }
}

const DEVICE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const NAME_MAX = 256;

function json(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

function record(v: unknown): Record<string, unknown> | null {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

/** KyDrive's key fingerprint: hex SHA-256 of {"recipient","signing"} (kydrive client.ts). */
export async function vaultFingerprint(k: VaultPublicKey): Promise<string> {
  return bytesToHex(await sha256(utf8ToBytes(JSON.stringify({ recipient: k.recipient, signing: k.signing }))));
}

export class KyDriveLink {
  private readonly pending = new Map<number, Pending>();

  constructor(private readonly deps: KyDriveLinkDeps) {}

  /** Runs fn, turning failures into a reply the link page can show. */
  private async run(fn: () => Promise<LinkResult>): Promise<LinkResult> {
    try {
      return await fn();
    } catch (err) {
      if (err instanceof LinkError) return { ok: false, error: err.code, ...err.extra };
      return { ok: false, error: "failed" };
    }
  }

  private origin(tabId: number): string {
    const origin = this.deps.verifiedOrigin(tabId);
    if (origin === null) throw new LinkError("not-verified");
    return origin;
  }

  private async key(request: Record<string, unknown>): Promise<Record<string, unknown>> {
    const r = await this.deps.keyCore(request);
    if (!r.ok) throw new LinkError(r.error, r.message !== undefined ? { message: r.message } : {});
    return r;
  }

  private async fetch(tabId: number, req: Omit<RelayFetch, "type" | "origin">): Promise<{ status: number; text: string }> {
    // The verdict is checked again before every request, and the content script refuses the
    // request on any other origin: a navigation ends the link.
    const origin = this.origin(tabId);
    const r = record(await this.deps.relay(tabId, { type: RELAY_FETCH, origin, ...req }));
    const body = typeof r?.["body"] === "string" ? base64ToBytes(r["body"]) : null;
    if (r?.["ok"] !== true || typeof r["status"] !== "number" || body === null) throw new LinkError("relay");
    return { status: r["status"], text: new TextDecoder().decode(body) };
  }

  /** A request signed in the key worker by the account's device key. */
  private async signed(tabId: number, origin: string, account: string, method: RelayFetch["method"], path: string, body?: unknown) {
    const bytes = body === undefined ? new Uint8Array(0) : utf8ToBytes(JSON.stringify(body));
    const h = await this.key({ op: "kydrive-sign", origin, account, method, path, body: bytesToBase64(bytes) });
    const headers = record(h["headers"]) as Record<string, string> | null;
    if (headers === null) throw new LinkError("failed");
    return this.fetch(tabId, {
      method,
      path,
      headers: body === undefined ? headers : { ...headers, "Content-Type": "application/json" },
      ...(body === undefined ? {} : { body: bytesToBase64(bytes) }),
      session: false,
    });
  }

  private static ok(r: { status: number; text: string }): unknown {
    if (r.status < 200 || r.status > 299) throw new LinkError("server", { status: r.status });
    return json(r.text);
  }

  private pendingFor(tabId: number, existing: boolean): Pending {
    const p = this.pending.get(tabId);
    if (p === undefined || p.existing !== existing || p.origin !== this.origin(tabId)) throw new LinkError("no-link");
    return p;
  }

  /** The accounts this browser's KyVerify has linked on the tab's origin. */
  status(tabId: number): Promise<LinkResult> {
    return this.run(async () => {
      const origin = this.origin(tabId);
      const r = await this.key({ op: "kydrive-accounts", origin });
      return { ok: true, origin, accounts: r["accounts"] };
    });
  }

  /** Steps 1 and 2. Returns the account for the user to confirm. */
  start(tabId: number): Promise<LinkResult> {
    return this.run(async () => {
      const origin = this.origin(tabId);
      this.pending.delete(tabId);
      const verifier = bytesToBase64Url(randomBytes(32));
      const challenge = bytesToBase64Url(await sha256(utf8ToBytes(verifier)));
      const state = bytesToBase64Url(randomBytes(16));
      const approve = await this.fetch(tabId, {
        method: "POST",
        path: "/api/devices/approve",
        headers: { "Content-Type": "application/json" },
        body: bytesToBase64(
          utf8ToBytes(JSON.stringify({ redirect: `${origin}/`, challenge, state, name: PRODUCT_NAME, platform: "vault-browser" })),
        ),
        session: true,
      });
      const a = record(json(approve.text));
      if (approve.status === 403 && a?.["code"] === "step_up_required") {
        throw new LinkError("step-up", { method: a["method"] === "password" ? "password" : "sso" });
      }
      if (approve.status === 401) throw new LinkError("signed-out");
      const redirect = record(KyDriveLink.ok(approve))?.["redirect"];
      if (typeof redirect !== "string" || !redirect.startsWith(`${origin}/?`)) throw new LinkError("failed");
      const query = new URL(redirect).searchParams;
      const code = query.get("code");
      // The state ties the code to this link, as OAuth's does.
      if (code === null || code === "" || query.get("state") !== state) throw new LinkError("failed");

      const device = await this.key({ op: "kydrive-device", origin });
      const token = await this.fetch(tabId, {
        method: "POST",
        path: "/api/vault-browser/token",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: bytesToBase64(utf8ToBytes(new URLSearchParams({ code, verifier, publicKey: String(device["publicKey"]) }).toString())),
        session: false,
      });
      const t = record(KyDriveLink.ok(token));
      const linked = await this.key({
        op: "kydrive-link",
        origin,
        link: { token: t?.["token"], user_id: t?.["user_id"], org_id: t?.["org_id"] },
      });
      const account = String(linked["account"]);
      const name = typeof t?.["user"] === "string" && t["user"] !== "" && t["user"].length <= NAME_MAX && !hasControlChars(t["user"]) ? t["user"] : account;

      const keys = await this.signed(tabId, origin, account, "GET", `/api/vault-keys/${encodeURIComponent(account)}`);
      if (keys.status !== 404) KyDriveLink.ok(keys);
      const existing = keys.status !== 404;
      this.pending.set(tabId, { origin, account, existing });
      return { ok: true, origin, account, name, existing };
    });
  }

  /** Step 4, new account: returns the recovery key, to show once. */
  create(tabId: number): Promise<LinkResult> {
    return this.run(async () => {
      const { origin, account } = this.pendingFor(tabId, false);
      const made = await this.key({ op: "kydrive-create", origin, account });
      const key = parseVaultPublicKey(made["publicKey"]);
      if (key === null) throw new LinkError("failed");
      const path = `/api/vault-keys/${encodeURIComponent(account)}`;
      if ((await this.signed(tabId, origin, account, "GET", path)).status === 404) {
        KyDriveLink.ok(await this.signed(tabId, origin, account, "PUT", "/api/vault-keys", key));
      }
      try {
        await this.checkEnrolled(tabId, origin, account, key);
      } catch (err) {
        // KyDrive holds another key, so this one was never enrolled. Any other error keeps it:
        // the PUT may have landed, and no recovery key exists for it yet.
        if (err instanceof LinkError && err.code === "key-mismatch") {
          this.pending.delete(tabId);
          await this.deps.keyCore({ op: "kydrive-forget", origin, account });
        }
        throw err;
      }
      const rec = await this.key({ op: "kydrive-recovery", origin, account });
      KyDriveLink.ok(await this.signed(tabId, origin, account, "POST", "/api/vault-recovery", rec["upload"]));
      await this.key({ op: "kydrive-recovery-done", origin, account });
      this.pending.delete(tabId);
      return { ok: true, recovery: rec["recovery"], fingerprint: await vaultFingerprint(key) };
    });
  }

  /** Step 4, existing account: opens its recovery copy with the recovery key. */
  restore(tabId: number, recovery: unknown): Promise<LinkResult> {
    return this.run(async () => {
      const { origin, account } = this.pendingFor(tabId, true);
      if (typeof recovery !== "string") throw new LinkError("invalid");
      const copy = KyDriveLink.ok(await this.signed(tabId, origin, account, "GET", "/api/vault-recovery"));
      const made = await this.key({ op: "kydrive-restore", origin, account, recovery: recovery.trim(), upload: copy });
      const key = parseVaultPublicKey(made["publicKey"]);
      if (key === null) throw new LinkError("failed");
      try {
        await this.checkEnrolled(tabId, origin, account, key);
      } catch (err) {
        await this.deps.keyCore({ op: "kydrive-forget", origin, account });
        throw err;
      }
      this.pending.delete(tabId);
      return { ok: true, fingerprint: await vaultFingerprint(key) };
    });
  }

  private async checkEnrolled(tabId: number, origin: string, account: string, key: VaultPublicKey): Promise<void> {
    const got = parseVaultPublicKey(
      KyDriveLink.ok(await this.signed(tabId, origin, account, "GET", `/api/vault-keys/${encodeURIComponent(account)}`)),
    );
    if (got?.recipient !== key.recipient || got.signing !== key.signing) throw new LinkError("key-mismatch");
  }

  /**
   * Cancels a link in progress and forgets its device key, but not an account already linked here. KyDrive refuses a vault-browser
   * device's own unlink (DELETE /api/devices/self), so the link page tells the user to remove
   * the device from KyDrive's Devices page; unused, it also expires after 90 days.
   */
  cancel(tabId: number): Promise<LinkResult> {
    return this.run(async () => {
      const p = this.pending.get(tabId);
      this.pending.delete(tabId);
      if (p !== undefined) await this.key({ op: "kydrive-cancel", origin: p.origin, account: p.account });
      return { ok: true };
    });
  }

  /** Step 5: whether the page holds its own vault key here, and the account's page devices. */
  pageDevices(tabId: number, account: unknown): Promise<LinkResult> {
    return this.run(async () => {
      if (typeof account !== "string") throw new LinkError("invalid");
      const origin = this.origin(tabId);
      const key = record(await this.deps.relay(tabId, { type: RELAY_PAGE_KEY, origin, user: account, clear: false }));
      const list = KyDriveLink.ok(await this.fetch(tabId, { method: "GET", path: "/api/devices", headers: {}, session: true }));
      const devices = (Array.isArray(list) ? list : [])
        .map(record)
        .filter((d): d is Record<string, unknown> => d?.["platform"] === "vault-browser" && d["name"] !== PRODUCT_NAME)
        .filter((d) => typeof d["id"] === "string" && DEVICE_ID_RE.test(d["id"]))
        .map((d) => ({ id: d["id"], name: String(d["name"]).slice(0, 100), created: String(d["created"] ?? "").slice(0, 40) }));
      return { ok: true, pageKey: key?.["present"] === true, devices };
    });
  }

  /** Revokes one page device (without a wipe) and deletes the page's key in this browser. */
  removePageDevice(tabId: number, account: unknown, id: unknown): Promise<LinkResult> {
    return this.run(async () => {
      if (typeof account !== "string" || typeof id !== "string" || !DEVICE_ID_RE.test(id)) throw new LinkError("invalid");
      this.origin(tabId);
      const path = `/api/devices/${encodeURIComponent(id)}?wipe=false`;
      KyDriveLink.ok(await this.fetch(tabId, { method: "DELETE", path, headers: {}, session: true }));
      await this.deps.relay(tabId, { type: RELAY_PAGE_KEY, origin: this.origin(tabId), user: account, clear: true });
      return { ok: true };
    });
  }

  /** Deletes a linked account's keys from KyVerify (see cancel for the server side). */
  forget(tabId: number, account: unknown): Promise<LinkResult> {
    return this.run(async () => {
      if (typeof account !== "string") throw new LinkError("invalid");
      await this.key({ op: "kydrive-forget", origin: this.origin(tabId), account });
      return { ok: true };
    });
  }

  tabClosed(tabId: number): void {
    this.pending.delete(tabId);
  }
}

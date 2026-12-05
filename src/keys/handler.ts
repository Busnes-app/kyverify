/**
 * The key worker's whole API. Only the background sends these, through the offscreen document
 * (Chrome, Edge) or directly (Firefox), and it adds the managed policy. Bytes travel as base64,
 * because Chrome's runtime messaging is JSON. No reply ever carries a private key: only public
 * keys, signatures and opened plaintext. The one exception is KyDrive's recovery key, made
 * once at link and returned for KyVerify's own link page to show (kydrive-recovery).
 */

import { normalizeHttpsOrigin } from "../config/origins.js";
import { base64ToBytes, bytesToBase64, hasControlChars } from "../core/bytes.js";
import type { KeyEngine } from "./engine.js";
import { KyDriveError, parseLinkAccount, type KyDriveVault } from "./kydrive.js";
import { KEY_KINDS, KeyStoreError, passphraseBytes, type KeyKind, type KeyStore, type Scope } from "./store.js";

export const KEYCORE_TARGET = "kyverify:keycore";

export type KeyResponse = ({ readonly ok: true } & Record<string, unknown>) | { readonly ok: false; readonly error: string; readonly message?: string };

/** 16 MiB of base64 per field: one message, never a bulk channel. */
const MAX_B64 = 16 << 20;
const ACCOUNT_RE = /^[\x21-\x7e]{1,256}$/;
const ID_RE = /^[0-9a-f]{32}$/;
const LABEL_RE = /^[\x20-\x7e]{1,128}$/;

class BadRequest extends Error {}

function field(msg: Record<string, unknown>, name: string): unknown {
  return Object.hasOwn(msg, name) ? msg[name] : undefined;
}

function str(msg: Record<string, unknown>, name: string, re: RegExp): string {
  const v = field(msg, name);
  if (typeof v !== "string" || !re.test(v)) throw new BadRequest(name);
  return v;
}

function b64(msg: Record<string, unknown>, name: string, optional = false): Uint8Array {
  const v = field(msg, name);
  if (v === undefined && optional) return new Uint8Array(0);
  const b = typeof v === "string" && v.length <= MAX_B64 ? base64ToBytes(v) : null;
  if (b === null) throw new BadRequest(name);
  return b;
}

function scope(msg: Record<string, unknown>): Scope {
  return { origin: scopeOrigin(msg), account: str(msg, "account", ACCOUNT_RE) };
}

function kind(msg: Record<string, unknown>): KeyKind {
  const k = field(msg, "kind");
  if (!(KEY_KINDS as readonly unknown[]).includes(k)) throw new BadRequest("kind");
  return k as KeyKind;
}

function userId(msg: Record<string, unknown>): { name: string; email: string } | undefined {
  const u = field(msg, "userId");
  if (u === undefined) return undefined;
  if (typeof u !== "object" || u === null) throw new BadRequest("userId");
  const r = u as Record<string, unknown>;
  const name = str(r, "name", /^[^<>]{1,128}$/);
  if (hasControlChars(name)) throw new BadRequest("userId");
  return { name, email: str(r, "email", /^[\x21-\x7e]{3,254}$/) };
}

const METHOD_RE = /^(GET|POST|PUT|DELETE)$/;
// A KyDrive API path with an optional query, as the server signs it (kydrive devicesig.go).
const API_PATH_RE = /^\/api\/[A-Za-z0-9._~%/-]{1,512}(\?[A-Za-z0-9._~%=&-]{0,512})?$/;
const RECOVERY_RE = /^[\x20-\x7e]{8,512}$/;
const MAX_UPLOAD = 64 << 10;

/** Opens scope's stored KyDrive account unless it (or its link in progress) is open. */
async function openKyDrive(store: KeyStore, vault: KyDriveVault, s: Scope): Promise<void> {
  // A link in progress has nothing stored yet. A stored account stays usable only while the
  // store is unlocked, even when it is already open.
  if (vault.isPending(s.origin, s.account)) return;
  if (!(await store.status()).unlocked) throw new KeyStoreError("locked");
  if (vault.isOpen(s.origin, s.account)) return;
  const rec = (await store.find(s.origin, "kydrive")).find((r) => r.account === s.account);
  if (rec === undefined) throw new KeyStoreError("not-found");
  await store.use(s, rec.id, (_r, secret) => vault.unlock(s.origin, s.account, secret));
}

/**
 * Stores the new account bundle and drops any older one for the same scope. If storing fails,
 * the vault closes: a retry must not find an open account that was never kept.
 */
async function keepKyDrive(store: KeyStore, vault: KyDriveVault, s: Scope, secret: Uint8Array): Promise<KeyResponse> {
  let publicKey, id;
  try {
    publicKey = await vault.publicKey();
    id = await store.put(s, "kydrive", JSON.stringify(publicKey), secret);
  } catch (e) {
    await vault.close();
    throw e;
  }
  for (const r of await store.find(s.origin, "kydrive")) if (r.account === s.account && r.id !== id) await store.delete(s, r.id);
  return { ok: true, publicKey };
}

async function handleKyDrive(store: KeyStore, vault: KyDriveVault, op: string, msg: Record<string, unknown>): Promise<KeyResponse> {
  switch (op) {
    case "kydrive-device": {
      const origin = scopeOrigin(msg);
      return { ok: true, publicKey: await vault.device(origin) };
    }
    case "kydrive-link": {
      const account = parseLinkAccount(field(msg, "link"));
      if (account === null) throw new BadRequest("link");
      return { ok: true, account: await vault.link(scopeOrigin(msg), account) };
    }
    case "kydrive-create": {
      const s = scope(msg);
      await store.writable();
      // A retry after a later link step failed: the key exists, so the link can go on.
      if (vault.isOpen(s.origin, s.account)) return { ok: true, publicKey: await vault.publicKey() };
      return keepKyDrive(store, vault, s, await vault.create(s.origin, s.account));
    }
    case "kydrive-restore": {
      const s = scope(msg);
      const recovery = str(msg, "recovery", RECOVERY_RE);
      const upload = field(msg, "upload");
      if (typeof upload !== "object" || upload === null || JSON.stringify(upload).length > MAX_UPLOAD) throw new BadRequest("upload");
      await store.writable();
      return keepKyDrive(store, vault, s, await vault.restore(s.origin, s.account, recovery, upload));
    }
    case "kydrive-sign": {
      const s = scope(msg);
      const method = str(msg, "method", METHOD_RE);
      const path = str(msg, "path", API_PATH_RE);
      if (path.includes("..")) throw new BadRequest("path");
      await openKyDrive(store, vault, s);
      return { ok: true, headers: await vault.sign(s.origin, method, path, b64(msg, "body", true)) };
    }
    case "kydrive-public": {
      const s = scope(msg);
      await openKyDrive(store, vault, s);
      return { ok: true, publicKey: await vault.publicKey() };
    }
    case "kydrive-recovery": {
      const s = scope(msg);
      await openKyDrive(store, vault, s);
      return { ok: true, ...(await vault.recovery(s.origin, s.account)) };
    }
    case "kydrive-recovery-done": {
      const s = scope(msg);
      vault.recoveryDone(s.origin, s.account);
      return { ok: true };
    }
    case "kydrive-accounts":
      return { ok: true, accounts: (await store.find(scopeOrigin(msg), "kydrive")).map(({ account, publicKey }) => ({ account, publicKey })) };
    case "kydrive-cancel": {
      // Ends a link in progress only: a stored account for the same scope stays.
      const s = scope(msg);
      if (vault.isPending(s.origin, s.account)) await vault.close();
      return { ok: true };
    }
    case "kydrive-forget": {
      const s = scope(msg);
      for (const r of (await store.find(s.origin, "kydrive")).filter((x) => x.account === s.account)) await store.delete(s, r.id);
      if (vault.isOpen(s.origin, s.account) || vault.isPending(s.origin, s.account)) await vault.close();
      return { ok: true };
    }
    default:
      throw new BadRequest("op");
  }
}

function scopeOrigin(msg: Record<string, unknown>): string {
  const origin = field(msg, "origin");
  if (typeof origin !== "string" || normalizeHttpsOrigin(origin) !== origin) throw new BadRequest("origin");
  return origin;
}

export async function handleKeyRequest(store: KeyStore, engine: KeyEngine, raw: unknown, vault?: KyDriveVault): Promise<KeyResponse> {
  try {
    if (typeof raw !== "object" || raw === null) throw new BadRequest("request");
    const msg = raw as Record<string, unknown>;
    const policy = field(msg, "policy");
    const requirePassphrase =
      typeof policy === "object" && policy !== null && (policy as Record<string, unknown>)["requirePassphrase"] === true;
    const { passphraseSet } = await store.status();
    // Managed config (or, later, the signed policy) can require a passphrase before any key use.
    const refused = requirePassphrase && !passphraseSet;
    const REQUIRED = { ok: false, error: "passphrase-required" } as const;

    const op = field(msg, "op");
    if (typeof op === "string" && op.startsWith("kydrive-")) {
      if (refused) return REQUIRED;
      if (vault === undefined) throw new BadRequest("op");
      return await handleKyDrive(store, vault, op, msg);
    }
    switch (op) {
      case "status":
        return { ok: true, ...(await store.status()), required: requirePassphrase };
      case "lock":
        store.lock();
        // An open KyDrive account goes too: Firefox's lock reaches this worker, it doesn't end it.
        await vault?.close();
        return { ok: true };
      case "unlock":
        await store.unlock(passphraseBytes(field(msg, "passphrase")));
        return { ok: true };
      case "set-passphrase": {
        const current = field(msg, "current");
        await store.setPassphrase(passphraseBytes(field(msg, "passphrase")), current === undefined ? undefined : passphraseBytes(current));
        return { ok: true };
      }
      case "remove-passphrase":
        if (requirePassphrase) return REQUIRED;
        await store.removePassphrase(passphraseBytes(field(msg, "current")));
        return { ok: true };
      case "generate": {
        if (refused) return REQUIRED;
        const s = scope(msg);
        const k = kind(msg);
        const uid = userId(msg);
        const { publicKey, secret } = await engine.generate(k, uid === undefined ? {} : { userId: uid });
        return { ok: true, id: await store.put(s, k, publicKey, secret), kind: k, publicKey };
      }
      case "list":
        return { ok: true, keys: await store.list(scope(msg)) };
      case "delete":
        await store.delete(scope(msg), str(msg, "id", ID_RE));
        return { ok: true };
      case "sign": {
        if (refused) return REQUIRED;
        const label = str(msg, "label", LABEL_RE);
        const message = b64(msg, "message");
        const sig = await store.use(scope(msg), str(msg, "id", ID_RE), (rec, secret) =>
          engine.sign(rec.kind, secret, label, message),
        );
        return { ok: true, signature: bytesToBase64(sig) };
      }
      case "open": {
        if (refused) return REQUIRED;
        const req = { info: b64(msg, "info", true), aad: b64(msg, "aad", true), sealed: b64(msg, "sealed") };
        const pt = await store.use(scope(msg), str(msg, "id", ID_RE), (rec, secret) =>
          engine.open(rec.kind, secret, req),
        );
        try {
          return { ok: true, plaintext: bytesToBase64(pt) };
        } finally {
          pt.fill(0);
        }
      }
      default:
        throw new BadRequest("op");
    }
  } catch (err) {
    if (err instanceof KeyStoreError) return { ok: false, error: err.code };
    if (err instanceof BadRequest) return { ok: false, error: "invalid" };
    // KyDrive's own message (a wrong recovery key, an expired link) is safe to show.
    if (err instanceof KyDriveError) return { ok: false, error: "kydrive", message: err.message.slice(0, 200) };
    return { ok: false, error: "failed" };
  }
}

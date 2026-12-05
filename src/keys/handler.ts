/**
 * The key worker's whole API. Only the background sends these, through the offscreen document
 * (Chrome, Edge) or directly (Firefox), and it adds the managed policy. Bytes travel as base64,
 * because Chrome's runtime messaging is JSON. No reply ever carries a private key: only public
 * keys, signatures and opened plaintext.
 */

import { normalizeHttpsOrigin } from "../config/origins.js";
import { base64ToBytes, bytesToBase64, hasControlChars } from "../core/bytes.js";
import type { KeyEngine } from "./engine.js";
import { KEY_KINDS, KeyStoreError, passphraseBytes, type KeyKind, type KeyStore, type Scope } from "./store.js";

export const KEYCORE_TARGET = "kyverify:keycore";

export type KeyResponse = ({ readonly ok: true } & Record<string, unknown>) | { readonly ok: false; readonly error: string };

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
  const origin = field(msg, "origin");
  if (typeof origin !== "string" || normalizeHttpsOrigin(origin) !== origin) throw new BadRequest("origin");
  return { origin, account: str(msg, "account", ACCOUNT_RE) };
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

export async function handleKeyRequest(store: KeyStore, engine: KeyEngine, raw: unknown): Promise<KeyResponse> {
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

    switch (field(msg, "op")) {
      case "status":
        return { ok: true, ...(await store.status()), required: requirePassphrase };
      case "lock":
        store.lock();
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
    return { ok: false, error: "failed" };
  }
}

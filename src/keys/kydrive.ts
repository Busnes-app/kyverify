/**
 * KyDrive's vault in the key worker (design §6; kydrive vault-browser-extension spec, "Device
 * link and editing"). It runs KyDrive's own `cmd/vault-browser` wasm, the same vault client
 * source as KyDrive's native apps, so the device key, the account's vault key and request
 * signing stay inside the worker.
 *
 * One KyDrive account is open at a time. The wasm seals its keys (device key, token and vault
 * identity) under a passphrase; KyVerify picks a random one per link and stores it, with the
 * sealed bundle, as a `kydrive` record in the key store. The user's only passphrase is
 * KyVerify's own unlock passphrase.
 */

import { base64ToBytes, bytesToBase64, randomBytes } from "../core/bytes.js";
import type { AssetUrl } from "./engine.js";

/** KyDrive's two wasm entry points (kydrive cmd/vault-browser/main_js.go). */
export interface KyDriveWasm {
  call(action: string, input: unknown): unknown;
}

/** What the store keeps: the random passphrase and the bundle the wasm sealed under it. */
export interface KyDriveSecret {
  readonly p: string;
  readonly s: string;
}

export interface VaultPublicKey {
  readonly recipient: string;
  readonly signing: string;
}

export interface KyDriveLinkAccount {
  readonly token: string;
  readonly user_id: string;
  readonly org_id: string;
}

const TOKEN_RE = /^kyd_[A-Za-z0-9_-]{16,128}$/;
const ID_RE = /^[\x21-\x7e]{1,256}$/;

export function parseLinkAccount(v: unknown): KyDriveLinkAccount | null {
  if (typeof v !== "object" || v === null) return null;
  const r = v as Record<string, unknown>;
  const token = r["token"];
  const user = r["user_id"];
  const org = r["org_id"];
  if (typeof token !== "string" || !TOKEN_RE.test(token)) return null;
  if (typeof user !== "string" || !ID_RE.test(user) || typeof org !== "string" || !ID_RE.test(org)) return null;
  return { token, user_id: user, org_id: org };
}

export function parseVaultPublicKey(v: unknown): VaultPublicKey | null {
  if (typeof v !== "object" || v === null) return null;
  const r = v as Record<string, unknown>;
  const recipient = r["recipient"];
  const signing = r["signing"];
  if (typeof recipient !== "string" || typeof signing !== "string" || recipient === "" || signing === "") return null;
  if (recipient.length > 8192 || signing.length > 8192) return null;
  return { recipient, signing };
}

export class KyDriveError extends Error {}

function unwrap(raw: unknown): unknown {
  const r = JSON.parse(String(raw)) as { value?: unknown; error?: string };
  if (typeof r.error === "string" && r.error !== "") throw new KyDriveError(r.error);
  return r.value;
}

/** Starts KyDrive's wasm once and takes its entry points off globalThis. */
export function loadKyDriveWasm(asset: AssetUrl): () => Promise<KyDriveWasm> {
  let loaded: Promise<KyDriveWasm> | null = null;
  return () => {
    loaded ??= (async () => {
      const g = globalThis as unknown as Record<string, unknown>;
      if (g["Go"] === undefined) await import(asset("wasm_exec.js").href);
      const Go = g["Go"] as new () => { importObject: WebAssembly.Imports; run(i: WebAssembly.Instance): Promise<void> };
      const go = new Go();
      const { instance } = await WebAssembly.instantiateStreaming(fetch(asset("kydrive-vault.wasm")), go.importObject);
      void go.run(instance);
      const fn = g["kyDriveVault"];
      delete g["kyDriveVault"];
      delete g["kyDriveVaultBytes"];
      if (typeof fn !== "function") throw new Error("kydrive-vault.wasm did not start");
      const call = fn as (action: string, json: string) => unknown;
      return { call: (action, input) => unwrap(call(action, JSON.stringify(input ?? null))) };
    })();
    return loaded;
  };
}

/**
 * The open KyDrive account. `pending` is a link in progress: the device key exists (and, after
 * `link`, the token) but no vault key is stored yet.
 */
export class KyDriveVault {
  private open: { origin: string; account: string | null; stored: boolean } | null = null;
  /** recoveryCreate's own sealed copy, kept until the server takes it (see recovery()). */
  private readonly pendingRecovery = new Map<string, string>();

  constructor(private readonly wasm: () => Promise<KyDriveWasm>) {}

  /** Starts a link for origin: forgets whatever was open and makes a fresh device key. */
  async device(origin: string): Promise<string> {
    const w = await this.wasm();
    w.call("lock", null);
    this.open = { origin, account: null, stored: false };
    return expectString(w.call("device", null));
  }

  /** Gives the pending device its account; returns the account's user ID. */
  async link(origin: string, account: KyDriveLinkAccount): Promise<string> {
    if (this.open?.origin !== origin || this.open.account !== null) throw new KyDriveError("no link in progress");
    const user = expectString((await this.wasm()).call("link", account));
    if (user !== account.user_id) throw new KyDriveError("account mismatch");
    this.open = { origin, account: user, stored: false };
    return user;
  }

  isPending(origin: string, account: string): boolean {
    return this.open?.origin === origin && this.open.account === account && !this.open.stored;
  }

  isOpen(origin: string, account: string): boolean {
    return this.open?.origin === origin && this.open.account === account && this.open.stored;
  }

  /** Opens a stored account: `secret` is its store record's plaintext. */
  async unlock(origin: string, account: string, secret: Uint8Array): Promise<void> {
    const s: unknown = JSON.parse(new TextDecoder().decode(secret));
    if (!isKyDriveSecret(s)) throw new KyDriveError("invalid record");
    const w = await this.wasm();
    w.call("lock", null);
    this.open = null;
    const user = expectString(w.call("unlock", { Passphrase: s.p, Sealed: s.s }));
    if (user !== account) {
      w.call("lock", null);
      throw new KyDriveError("account mismatch");
    }
    this.open = { origin, account, stored: true };
  }

  /** Makes the account's vault key on the pending device; returns what to store. */
  async create(origin: string, account: string): Promise<Uint8Array> {
    if (!this.isPending(origin, account)) throw new KyDriveError("no link in progress");
    const p = bytesToBase64(randomBytes(32));
    const sealed = expectString((await this.wasm()).call("createKey", p));
    return this.stored(origin, account, { p, s: sealed });
  }

  /** Opens the account's recovery copy with the recovery key on the pending device. */
  async restore(origin: string, account: string, recovery: string, upload: unknown): Promise<Uint8Array> {
    if (!this.isPending(origin, account)) throw new KyDriveError("no link in progress");
    const p = bytesToBase64(randomBytes(32));
    const sealed = expectString((await this.wasm()).call("recoveryRestore", { Recovery: recovery, Upload: upload, Passphrase: p }));
    return this.stored(origin, account, { p, s: sealed });
  }

  private stored(origin: string, account: string, secret: KyDriveSecret): Uint8Array {
    this.open = { origin, account, stored: true };
    // A pending recovery belongs to the key it was sealed to, not to this new one.
    this.pendingRecovery.delete(`${origin}\n${account}`);
    return new TextEncoder().encode(JSON.stringify(secret));
  }

  async publicKey(): Promise<VaultPublicKey> {
    const k = parseVaultPublicKey((await this.wasm()).call("publicKey", null));
    if (k === null) throw new KyDriveError("invalid public key");
    return k;
  }

  /** Signs one request as the open device: KyDrive's Authorization and KyDrive-* headers. */
  async sign(origin: string, method: string, path: string, body: Uint8Array): Promise<Record<string, string>> {
    const h = (await this.wasm()).call("sign", { Origin: origin, Method: method, Path: path, Body: bytesToBase64(body), Headers: {} });
    if (typeof h !== "object" || h === null) throw new KyDriveError("invalid headers");
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(h)) if (typeof v === "string") out[k] = v;
    return out;
  }

  /**
   * A recovery key and its registration. The same key comes back until `recoveryDone`, so a
   * reply lost after the server committed it doesn't orphan a key the user never saw.
   */
  async recovery(origin: string, account: string): Promise<{ recovery: string; upload: unknown }> {
    const k = `${origin}\n${account}`;
    const made = (await this.wasm()).call("recoveryCreate", { Sealed: this.pendingRecovery.get(k) ?? null }) as Record<string, unknown>;
    if (typeof made["recovery"] !== "string" || typeof made["sealed"] !== "string") throw new KyDriveError("invalid recovery");
    this.pendingRecovery.set(k, made["sealed"]);
    return { recovery: made["recovery"], upload: made["upload"] };
  }

  recoveryDone(origin: string, account: string): void {
    this.pendingRecovery.delete(`${origin}\n${account}`);
  }

  /** Forgets everything the wasm holds. */
  async close(): Promise<void> {
    if (this.open === null) return;
    this.open = null;
    (await this.wasm()).call("lock", null);
  }
}

function expectString(v: unknown): string {
  if (typeof v !== "string" || v === "") throw new KyDriveError("invalid reply");
  return v;
}

/** The sealed bundle is base64 from Go's []byte; checked so a bad record fails early. */
export function isKyDriveSecret(v: unknown): v is KyDriveSecret {
  if (typeof v !== "object" || v === null) return false;
  const r = v as Record<string, unknown>;
  return typeof r["p"] === "string" && typeof r["s"] === "string" && base64ToBytes(r["s"]) !== null;
}

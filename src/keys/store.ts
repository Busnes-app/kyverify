/**
 * KyVerify's key store (design §6, "Key storage"). Runs only in the key worker.
 *
 * - Every private key is encrypted under the install's device key: a non-extractable
 *   AES-256-GCM CryptoKey kept in the same IndexedDB. No page or content script can reach it.
 * - With an unlock passphrase set, each key is first encrypted under an unlock key, which is
 *   stored only wrapped under Argon2id(passphrase). That protects a copied profile.
 * - Each record's AAD names its (origin, account), id, kind and public key, so a record moved
 *   to another origin or account, or edited, fails to decrypt.
 * - `use` decrypts one key for one operation and zeroes it after.
 */

import { bytesToHex, concatBytes, randomBytes, toBufferSource, utf8ToBytes } from "../core/bytes.js";

export const KEY_KINDS = ["xwing", "hybridsig", "age", "openpgp", "olm"] as const;
export type KeyKind = (typeof KEY_KINDS)[number];
/** `kydrive` is a KyDrive account's sealed vault bundle (kydrive.ts), not a key the engine uses. */
export type StoredKind = KeyKind | "kydrive";

export interface Scope {
  readonly origin: string;
  readonly account: string;
}

export interface StoredKey {
  readonly v: 1;
  readonly origin: string;
  readonly account: string;
  readonly id: string;
  readonly kind: StoredKind;
  readonly publicKey: string;
  /** True when the secret is also under the unlock key. */
  readonly locked: boolean;
  readonly iv: Uint8Array;
  readonly ct: Uint8Array;
}

export interface UnlockRecord {
  readonly v: 1;
  readonly salt: Uint8Array;
  readonly t: number;
  readonly m: number;
  readonly p: number;
  readonly iv: Uint8Array;
  readonly wrapped: Uint8Array;
}

/** Persistence. `commit` writes all of its changes or none. */
export interface KeyDb {
  getDeviceKey(): Promise<CryptoKey | undefined>;
  putDeviceKey(key: CryptoKey): Promise<void>;
  getUnlock(): Promise<UnlockRecord | undefined>;
  getKey(id: string): Promise<StoredKey | undefined>;
  allKeys(): Promise<StoredKey[]>;
  deleteKey(id: string): Promise<void>;
  commit(change: { readonly unlock?: UnlockRecord | null; readonly keys: readonly StoredKey[] }): Promise<void>;
}

/** Argon2id(passphrase, salt, t, mKiB, p) -> 32 bytes. */
export type Kdf = (pass: Uint8Array, salt: Uint8Array, t: number, m: number, p: number) => Promise<Uint8Array>;

export type KeyStoreErrorCode = "locked" | "not-found" | "bad-passphrase" | "no-passphrase" | "invalid";

export class KeyStoreError extends Error {
  constructor(readonly code: KeyStoreErrorCode) {
    super(code);
  }
}

/** RFC 9106's second recommended option, with one lane: the worker is single-threaded. */
export const ARGON2_PARAMS = { t: 3, m: 64 * 1024, p: 1 } as const;
export const PASSPHRASE_MIN = 12;
export const PASSPHRASE_MAX = 1024;
const UNLOCK_AAD = utf8ToBytes("kyverify-unlock/1");
const subtle = (): SubtleCrypto => globalThis.crypto.subtle;
const GCM = "AES-GCM";

export function passphraseBytes(passphrase: unknown): Uint8Array {
  if (typeof passphrase !== "string") throw new KeyStoreError("invalid");
  const s = passphrase.normalize("NFC");
  if ([...s].length < PASSPHRASE_MIN || s.length > PASSPHRASE_MAX) throw new KeyStoreError("invalid");
  return utf8ToBytes(s);
}

export function recordAad(r: Pick<StoredKey, "origin" | "account" | "id" | "kind" | "publicKey">): Uint8Array {
  return utf8ToBytes(JSON.stringify(["kyverify-key/1", r.origin, r.account, r.id, r.kind, r.publicKey]));
}

/** A copy of secret bytes for SubtleCrypto, zeroed once fn is done with it. */
async function withCopy<T>(secret: Uint8Array, fn: (buf: ArrayBuffer) => Promise<T>): Promise<T> {
  const buf = toBufferSource(secret);
  try {
    return await fn(buf);
  } finally {
    new Uint8Array(buf).fill(0);
  }
}

async function gcmKey(raw: Uint8Array): Promise<CryptoKey> {
  return withCopy(raw, (buf) => subtle().importKey("raw", buf, GCM, false, ["encrypt", "decrypt"]));
}

async function seal(key: CryptoKey, aad: Uint8Array, data: Uint8Array): Promise<{ iv: Uint8Array; ct: Uint8Array }> {
  const iv = randomBytes(12);
  const ct = await withCopy(data, (buf) =>
    subtle().encrypt({ name: GCM, iv: toBufferSource(iv), additionalData: toBufferSource(aad) }, key, buf),
  );
  return { iv, ct: new Uint8Array(ct) };
}

async function open(key: CryptoKey, aad: Uint8Array, iv: Uint8Array, ct: Uint8Array): Promise<Uint8Array> {
  const pt = await subtle().decrypt({ name: GCM, iv: toBufferSource(iv), additionalData: toBufferSource(aad) }, key, toBufferSource(ct));
  return new Uint8Array(pt);
}

/** Wraps a raw unlock key under Argon2id(passphrase). Exported for the test vectors. */
export async function wrapUnlockKey(
  kdf: Kdf,
  pass: Uint8Array,
  raw: Uint8Array,
  salt: Uint8Array = randomBytes(16),
  iv: Uint8Array = randomBytes(12),
): Promise<UnlockRecord> {
  const { t, m, p } = ARGON2_PARAMS;
  const kek = await kdf(pass, salt, t, m, p);
  try {
    const key = await gcmKey(kek);
    const ct = await withCopy(raw, (buf) =>
      subtle().encrypt({ name: GCM, iv: toBufferSource(iv), additionalData: toBufferSource(UNLOCK_AAD) }, key, buf),
    );
    return { v: 1, salt, t, m, p, iv, wrapped: new Uint8Array(ct) };
  } finally {
    kek.fill(0);
  }
}

/** Returns the raw unlock key, or throws bad-passphrase. Refuses parameters below ours. */
export async function unwrapUnlockKey(kdf: Kdf, pass: Uint8Array, rec: UnlockRecord): Promise<Uint8Array> {
  if (rec.v !== 1 || rec.t < ARGON2_PARAMS.t || rec.m < ARGON2_PARAMS.m || rec.p < 1 || rec.salt.length < 16) {
    throw new KeyStoreError("invalid");
  }
  const kek = await kdf(pass, rec.salt, rec.t, rec.m, rec.p);
  try {
    return await open(await gcmKey(kek), UNLOCK_AAD, rec.iv, rec.wrapped);
  } catch {
    throw new KeyStoreError("bad-passphrase");
  } finally {
    kek.fill(0);
  }
}

export class KeyStore {
  /** The unlock key for this browser session; non-extractable, dropped by lock(). */
  private unlockKey: CryptoKey | null = null;

  constructor(
    private readonly db: KeyDb,
    private readonly kdf: Kdf,
  ) {}

  async status(): Promise<{ passphraseSet: boolean; unlocked: boolean }> {
    const set = (await this.db.getUnlock()) !== undefined;
    return { passphraseSet: set, unlocked: !set || this.unlockKey !== null };
  }

  lock(): void {
    this.unlockKey = null;
  }

  async unlock(pass: Uint8Array): Promise<void> {
    const rec = await this.db.getUnlock();
    if (rec === undefined) throw new KeyStoreError("no-passphrase");
    this.unlockKey = await this.importUnlock(await unwrapUnlockKey(this.kdf, pass, rec));
  }

  /** Sets the passphrase, or changes it when `current` is the one set now. */
  async setPassphrase(pass: Uint8Array, current?: Uint8Array): Promise<void> {
    const rec = await this.db.getUnlock();
    if (rec !== undefined) {
      if (current === undefined) throw new KeyStoreError("bad-passphrase");
      const raw = await unwrapUnlockKey(this.kdf, current, rec);
      try {
        const next = await wrapUnlockKey(this.kdf, pass, raw);
        await this.db.commit({ unlock: next, keys: [] });
        this.unlockKey = await this.importUnlock(raw);
      } finally {
        raw.fill(0);
      }
      return;
    }
    const raw = randomBytes(32);
    try {
      const next = await wrapUnlockKey(this.kdf, pass, raw);
      const key = await gcmKey(raw);
      const keys = await this.rewrap((secret, r) => this.encrypt(r, secret, key));
      await this.db.commit({ unlock: next, keys });
      this.unlockKey = key;
    } finally {
      raw.fill(0);
    }
  }

  async removePassphrase(current: Uint8Array): Promise<void> {
    const rec = await this.db.getUnlock();
    if (rec === undefined) throw new KeyStoreError("no-passphrase");
    const raw = await unwrapUnlockKey(this.kdf, current, rec);
    try {
      this.unlockKey = await this.importUnlock(raw);
    } finally {
      raw.fill(0);
    }
    const keys = await this.rewrap((secret, r) => this.encrypt(r, secret, null));
    await this.db.commit({ unlock: null, keys });
    this.unlockKey = null;
  }

  /** Stores a new private key for scope and returns its id. Zeroes `secret`. */
  async put(scope: Scope, kind: StoredKind, publicKey: string, secret: Uint8Array): Promise<string> {
    try {
      const inner = await this.innerKey();
      const id = bytesToHex(randomBytes(16));
      const rec = await this.encrypt({ ...scope, id, kind, publicKey }, secret, inner);
      await this.db.commit({ keys: [rec] });
      return id;
    } finally {
      secret.fill(0);
    }
  }

  /** Throws locked when a new key could not be stored now. */
  async writable(): Promise<void> {
    await this.innerKey();
  }

  /** Every record of one kind for origin, across its accounts. */
  async find(origin: string, kind: StoredKind): Promise<{ id: string; account: string; publicKey: string }[]> {
    return (await this.db.allKeys())
      .filter((r) => r.origin === origin && r.kind === kind)
      .map(({ id, account, publicKey }) => ({ id, account, publicKey }));
  }

  async list(scope: Scope): Promise<{ id: string; kind: StoredKind; publicKey: string }[]> {
    return (await this.db.allKeys())
      .filter((r) => r.origin === scope.origin && r.account === scope.account)
      .map(({ id, kind, publicKey }) => ({ id, kind, publicKey }));
  }

  async delete(scope: Scope, id: string): Promise<void> {
    await this.get(scope, id);
    await this.db.deleteKey(id);
  }

  /** Decrypts one key of scope for fn, and zeroes it afterwards. */
  async use<T>(scope: Scope, id: string, fn: (key: StoredKey, secret: Uint8Array) => Promise<T>): Promise<T> {
    const rec = await this.get(scope, id);
    const secret = await this.decrypt(rec);
    try {
      return await fn(rec, secret);
    } finally {
      secret.fill(0);
    }
  }

  private async get(scope: Scope, id: string): Promise<StoredKey> {
    const rec = await this.db.getKey(id);
    if (rec === undefined || rec.origin !== scope.origin || rec.account !== scope.account) {
      throw new KeyStoreError("not-found");
    }
    return rec;
  }

  private async innerKey(): Promise<CryptoKey | null> {
    if ((await this.db.getUnlock()) === undefined) return null;
    if (this.unlockKey === null) throw new KeyStoreError("locked");
    return this.unlockKey;
  }

  private async importUnlock(raw: Uint8Array): Promise<CryptoKey> {
    return gcmKey(raw);
  }

  private async deviceKey(): Promise<CryptoKey> {
    const have = await this.db.getDeviceKey();
    if (have !== undefined) return have;
    const key = await subtle().generateKey({ name: GCM, length: 256 }, false, ["encrypt", "decrypt"]);
    await this.db.putDeviceKey(key);
    return key;
  }

  private async encrypt(
    r: Pick<StoredKey, "origin" | "account" | "id" | "kind" | "publicKey">,
    secret: Uint8Array,
    inner: CryptoKey | null,
  ): Promise<StoredKey> {
    const aad = recordAad(r);
    let payload = secret;
    if (inner !== null) {
      const s = await seal(inner, aad, secret);
      payload = concatBytes(s.iv, s.ct);
    }
    const { iv, ct } = await seal(await this.deviceKey(), aad, payload);
    return { v: 1, origin: r.origin, account: r.account, id: r.id, kind: r.kind, publicKey: r.publicKey, locked: inner !== null, iv, ct };
  }

  private async decrypt(rec: StoredKey): Promise<Uint8Array> {
    const aad = recordAad(rec);
    let payload: Uint8Array;
    try {
      payload = await open(await this.deviceKey(), aad, rec.iv, rec.ct);
    } catch {
      throw new KeyStoreError("invalid");
    }
    if (!rec.locked) return payload;
    if (this.unlockKey === null) {
      payload.fill(0);
      throw new KeyStoreError("locked");
    }
    try {
      return await open(this.unlockKey, aad, payload.subarray(0, 12), payload.subarray(12));
    } catch {
      throw new KeyStoreError("invalid");
    } finally {
      payload.fill(0);
    }
  }

  /** Re-encrypts every stored key (passphrase on or off). Needs the store unlocked. */
  private async rewrap(fn: (secret: Uint8Array, r: StoredKey) => Promise<StoredKey>): Promise<StoredKey[]> {
    const out: StoredKey[] = [];
    for (const r of await this.db.allKeys()) {
      const secret = await this.decrypt(r);
      try {
        out.push(await fn(secret, r));
      } finally {
        secret.fill(0);
      }
    }
    return out;
  }
}

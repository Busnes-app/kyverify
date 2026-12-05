/**
 * The wasm crypto behind the key store (design §6, "What KyVerify carries"), loaded from
 * KyVerify's own package in the key worker only:
 * - pqwasm (ky-primitives): X-Wing and hybridsig;
 * - kyvcrypto (KyVerify): the age mlkem768x25519 recipient and Argon2id;
 * - kypost-pgp (KyPost): OpenPGP v6 through gopenpgp v3;
 * - kycrypto (KyMessages): vodozemac Olm and Megolm.
 * Every byte array that held key material is zeroed by the caller after use.
 */

import { bytesToBase64, concatBytes, randomBytes, utf8ToBytes } from "../core/bytes.js";
import type { KeyKind, StoredKind } from "./store.js";

type GoResult<T> = T | { readonly error: string };

interface PqWasm {
  xwingGenerate(): GoResult<{ seed: Uint8Array; publicKey: Uint8Array }>;
  xwingOpen(seed: Uint8Array, info: Uint8Array, aad: Uint8Array, sealed: Uint8Array): GoResult<Uint8Array>;
  hybridsigGenerate(): GoResult<{ mldsaSeed: Uint8Array; ed25519Seed: Uint8Array; publicKey: Uint8Array }>;
  hybridsigSign(mldsaSeed: Uint8Array, ed25519Seed: Uint8Array, label: string, msg: Uint8Array): GoResult<Uint8Array>;
}

interface KyvCrypto {
  ageGenerate(): GoResult<{ identity: Uint8Array; recipient: string }>;
  ageDecrypt(identity: Uint8Array, ciphertext: Uint8Array): GoResult<Uint8Array>;
  argon2id(pass: Uint8Array, salt: Uint8Array, t: number, m: number, p: number): GoResult<Uint8Array>;
}

interface KypostPgp {
  generate(req: { profile: string; userIDs: { name: string; email: string }[] }): GoResult<{
    privateKey: string;
    publicKey: string;
  }>;
}

interface OlmAccount {
  readonly ed25519: string;
  readonly curve25519: string;
  pickle(key: Uint8Array): string;
  free(): void;
}

interface VodozemacModule {
  default(init: { module_or_path: URL }): Promise<unknown>;
  Account: new () => OlmAccount;
}

interface GoRuntime {
  readonly importObject: WebAssembly.Imports;
  run(instance: WebAssembly.Instance): Promise<void>;
}

/** Where the packaged files live; the worker passes its own origin. */
export type AssetUrl = (file: string) => URL;

function ok<T>(r: GoResult<T>): T {
  if (typeof r === "object" && r !== null && "error" in r && typeof (r as { error: unknown }).error === "string") {
    throw new Error((r as { error: string }).error);
  }
  return r as T;
}

export interface KeyEngine {
  argon2id(pass: Uint8Array, salt: Uint8Array, t: number, m: number, p: number): Promise<Uint8Array>;
  generate(kind: KeyKind, opts: { userId?: { name: string; email: string } }): Promise<{ publicKey: string; secret: Uint8Array }>;
  sign(kind: StoredKind, secret: Uint8Array, label: string, message: Uint8Array): Promise<Uint8Array>;
  open(kind: StoredKind, secret: Uint8Array, req: { info: Uint8Array; aad: Uint8Array; sealed: Uint8Array }): Promise<Uint8Array>;
}

export class WasmEngine implements KeyEngine {
  private readonly loaded = new Map<string, Promise<unknown>>();

  constructor(private readonly asset: AssetUrl) {}

  /** Starts one Go program once; it leaves its API on globalThis[name] and stays running. */
  private go<T>(file: string, name: string): Promise<T> {
    let p = this.loaded.get(file);
    if (p === undefined) {
      p = (async () => {
        const g = globalThis as unknown as Record<string, unknown>;
        if (g["Go"] === undefined) await import(this.asset("wasm_exec.js").href);
        const Go = g["Go"] as new () => GoRuntime;
        const go = new Go();
        const { instance } = await WebAssembly.instantiateStreaming(fetch(this.asset(file)), go.importObject);
        void go.run(instance);
        const api = g[name];
        if (api === undefined) throw new Error(`${file} did not start`);
        return api;
      })();
      this.loaded.set(file, p);
    }
    return p as Promise<T>;
  }

  private vodozemac(): Promise<VodozemacModule> {
    let p = this.loaded.get("kycrypto");
    if (p === undefined) {
      p = (async () => {
        const m = (await import(this.asset("kycrypto.js").href)) as VodozemacModule;
        await m.default({ module_or_path: this.asset("kycrypto_bg.wasm") });
        return m;
      })();
      this.loaded.set("kycrypto", p);
    }
    return p as Promise<VodozemacModule>;
  }

  async argon2id(pass: Uint8Array, salt: Uint8Array, t: number, m: number, p: number): Promise<Uint8Array> {
    const k = await this.go<KyvCrypto>("kyvcrypto.wasm", "kyvcrypto");
    return ok(k.argon2id(pass, salt, t, m, p));
  }

  async generate(kind: KeyKind, opts: { userId?: { name: string; email: string } }): Promise<{ publicKey: string; secret: Uint8Array }> {
    switch (kind) {
      case "xwing": {
        const r = ok((await this.go<PqWasm>("pqwasm.wasm", "pqwasm")).xwingGenerate());
        return { publicKey: bytesToBase64(r.publicKey), secret: r.seed };
      }
      case "hybridsig": {
        const r = ok((await this.go<PqWasm>("pqwasm.wasm", "pqwasm")).hybridsigGenerate());
        const secret = concatBytes(r.mldsaSeed, r.ed25519Seed);
        r.mldsaSeed.fill(0);
        r.ed25519Seed.fill(0);
        return { publicKey: bytesToBase64(r.publicKey), secret };
      }
      case "age": {
        const r = ok((await this.go<KyvCrypto>("kyvcrypto.wasm", "kyvcrypto")).ageGenerate());
        return { publicKey: r.recipient, secret: r.identity };
      }
      case "openpgp": {
        if (opts.userId === undefined) throw new Error("openpgp needs a user ID");
        const pgp = await this.go<KypostPgp>("kypost-pgp.wasm", "kypostPGP");
        const r = ok(pgp.generate({ profile: "v6", userIDs: [opts.userId] }));
        return { publicKey: r.publicKey, secret: utf8ToBytes(r.privateKey) };
      }
      case "olm": {
        const { Account } = await this.vodozemac();
        const account = new Account();
        const pickleKey = randomBytes(32);
        try {
          const publicKey = JSON.stringify({ curve25519: account.curve25519, ed25519: account.ed25519 });
          // secret = 32-byte pickle key || the account pickled under it.
          return { publicKey, secret: concatBytes(pickleKey, utf8ToBytes(account.pickle(pickleKey))) };
        } finally {
          pickleKey.fill(0);
          account.free();
        }
      }
    }
  }

  async sign(kind: StoredKind, secret: Uint8Array, label: string, message: Uint8Array): Promise<Uint8Array> {
    if (kind !== "hybridsig" || secret.length !== 64) throw new Error("this key cannot sign here");
    const pq = await this.go<PqWasm>("pqwasm.wasm", "pqwasm");
    return ok(pq.hybridsigSign(secret.subarray(0, 32), secret.subarray(32), label, message));
  }

  async open(kind: StoredKind, secret: Uint8Array, req: { info: Uint8Array; aad: Uint8Array; sealed: Uint8Array }): Promise<Uint8Array> {
    if (kind === "xwing") {
      const pq = await this.go<PqWasm>("pqwasm.wasm", "pqwasm");
      return ok(pq.xwingOpen(secret, req.info, req.aad, req.sealed));
    }
    if (kind === "age") {
      const k = await this.go<KyvCrypto>("kyvcrypto.wasm", "kyvcrypto");
      return ok(k.ageDecrypt(secret, req.sealed));
    }
    throw new Error("this key cannot open here");
  }
}

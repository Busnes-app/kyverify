import assert from "node:assert/strict";
import test from "node:test";
import { bytesToBase64, bytesToHex, concatBytes, sha256, utf8ToBytes } from "../../src/core/bytes.js";
import type { KeyEngine } from "../../src/keys/engine.js";
import { handleKeyRequest } from "../../src/keys/handler.js";
import { KeyStore, KeyStoreError, passphraseBytes, type KeyDb, type StoredKey, type UnlockRecord } from "../../src/keys/store.js";

/** In-memory KeyDb; structuredClone stands in for IndexedDB's copy on read and write. */
function memoryDb(): KeyDb & { keys: Map<string, StoredKey> } {
  let device: CryptoKey | undefined;
  let unlock: UnlockRecord | undefined;
  const keys = new Map<string, StoredKey>();
  return {
    keys,
    getDeviceKey: async () => device,
    putDeviceKey: async (k) => {
      if (device !== undefined) throw new Error("device key exists");
      device = k;
    },
    getUnlock: async () => (unlock === undefined ? undefined : structuredClone(unlock)),
    getKey: async (id) => (keys.has(id) ? structuredClone(keys.get(id)) : undefined),
    allKeys: async () => [...keys.values()].map((k) => structuredClone(k)),
    deleteKey: async (id) => void keys.delete(id),
    commit: async ({ unlock: u, keys: ks }) => {
      if (u === null) unlock = undefined;
      else if (u !== undefined) unlock = structuredClone(u);
      for (const k of ks) keys.set(k.id, structuredClone(k));
    },
  };
}

// Fast stand-in for Argon2id; the real one is tested against vectors in keys-wasm.test.ts.
const fastKdf = async (pass: Uint8Array, salt: Uint8Array): Promise<Uint8Array> => sha256(concatBytes(pass, salt));
const A = { origin: "https://drive.example.com", account: "alice@example.com" };
const B = { origin: "https://drive.other.example", account: "alice@example.com" };
const PASS = passphraseBytes("correct horse battery staple");
const secret = (): Uint8Array => new Uint8Array(32).fill(7);

test("a key opens only for the (origin, account) that stored it", async () => {
  const store = new KeyStore(memoryDb(), fastKdf);
  const id = await store.put(A, "xwing", "pub", secret());
  const seen = await store.use(A, id, async (_r, s) => bytesToHex(s));
  assert.equal(seen, bytesToHex(secret()));
  await assert.rejects(store.use(B, id, async () => 0), (e: KeyStoreError) => e.code === "not-found");
  await assert.rejects(store.use({ ...A, account: "bob@example.com" }, id, async () => 0), (e: KeyStoreError) => e.code === "not-found");
  assert.equal((await store.list(A)).length, 1);
  assert.deepEqual(await store.list(B), []);
  await assert.rejects(store.delete(B, id), (e: KeyStoreError) => e.code === "not-found");
});

test("a record moved to another origin, account or key fails to decrypt (AAD binding)", async () => {
  const db = memoryDb();
  const store = new KeyStore(db, fastKdf);
  const id = await store.put(A, "xwing", "pub", secret());
  const rec = db.keys.get(id)!;
  for (const forged of [
    { ...rec, origin: B.origin },
    { ...rec, account: "mallory" },
    { ...rec, publicKey: "other" },
    { ...rec, kind: "age" as const },
  ]) {
    db.keys.set(id, forged);
    await assert.rejects(store.use({ origin: forged.origin, account: forged.account }, id, async () => 0), (e: KeyStoreError) => e.code === "invalid");
  }
});

test("put zeroes the secret it was given, and use zeroes the one it decrypted", async () => {
  const store = new KeyStore(memoryDb(), fastKdf);
  const s = secret();
  const id = await store.put(A, "xwing", "pub", s);
  assert.deepEqual(s, new Uint8Array(32));
  let held: Uint8Array | null = null;
  await store.use(A, id, async (_r, k) => {
    held = k;
  });
  assert.deepEqual(held, new Uint8Array(32));
});

test("with a passphrase, keys need it each session; wrong ones are refused", async () => {
  const db = memoryDb();
  const store = new KeyStore(db, fastKdf);
  const before = await store.put(A, "xwing", "pub", secret());
  await store.setPassphrase(PASS);
  assert.equal(db.keys.get(before)!.locked, true, "keys stored before the passphrase are re-encrypted under it");
  assert.equal(await store.use(A, before, async (_r, s) => s[0]), 7);

  // A new session (or a copied profile): the device key alone opens nothing.
  const next = new KeyStore(db, fastKdf);
  assert.deepEqual(await next.status(), { passphraseSet: true, unlocked: false });
  await assert.rejects(next.use(A, before, async () => 0), (e: KeyStoreError) => e.code === "locked");
  await assert.rejects(next.put(A, "xwing", "pub", secret()), (e: KeyStoreError) => e.code === "locked");
  await assert.rejects(next.unlock(passphraseBytes("wrong horse battery staple")), (e: KeyStoreError) => e.code === "bad-passphrase");
  await next.unlock(PASS);
  assert.equal(await next.use(A, before, async (_r, s) => s[0]), 7);
  next.lock();
  await assert.rejects(next.use(A, before, async () => 0), (e: KeyStoreError) => e.code === "locked");
});

test("change and remove the passphrase", async () => {
  const db = memoryDb();
  const store = new KeyStore(db, fastKdf);
  await store.setPassphrase(PASS);
  const id = await store.put(A, "age", "pub", secret());
  const NEW = passphraseBytes("a different passphrase");
  await assert.rejects(store.setPassphrase(NEW), (e: KeyStoreError) => e.code === "bad-passphrase");
  await assert.rejects(store.setPassphrase(NEW, passphraseBytes("not the current one")), (e: KeyStoreError) => e.code === "bad-passphrase");
  await store.setPassphrase(NEW, PASS);
  const next = new KeyStore(db, fastKdf);
  await assert.rejects(next.unlock(PASS), (e: KeyStoreError) => e.code === "bad-passphrase");
  await next.unlock(NEW);
  await next.removePassphrase(NEW);
  assert.equal(db.keys.get(id)!.locked, false);
  assert.deepEqual(await new KeyStore(db, fastKdf).status(), { passphraseSet: false, unlocked: true });
  assert.equal(await new KeyStore(db, fastKdf).use(A, id, async (_r, s) => s[0]), 7);
});

test("passphrases are NFC-normalised and 12 to 1024 characters", () => {
  assert.deepEqual(passphraseBytes("Grüße, Krotri! ☃ unlock"), utf8ToBytes("Grüße, Krotri! ☃ unlock"));
  assert.throws(() => passphraseBytes("elevenchars"), KeyStoreError);
  assert.throws(() => passphraseBytes("x".repeat(1025)), KeyStoreError);
  assert.throws(() => passphraseBytes(12), KeyStoreError);
  assert.equal(passphraseBytes("☃".repeat(12)).length, 36);
});

// A fake engine whose secrets are known, to prove no reply ever carries one.
const SECRET = utf8ToBytes("THE-PRIVATE-KEY-BYTES-0123456789");
const fakeEngine: KeyEngine = {
  argon2id: async (p, s) => fastKdf(p, s),
  generate: async () => ({ publicKey: "public", secret: new Uint8Array(SECRET) }),
  sign: async (_k, s) => sha256(s),
  open: async () => utf8ToBytes("opened"),
};

test("the worker API: replies hold public keys and results, never a private key", async () => {
  const store = new KeyStore(memoryDb(), fastKdf);
  const call = (req: Record<string, unknown>) => handleKeyRequest(store, fakeEngine, req);
  const replies: unknown[] = [];
  const gen = await call({ op: "generate", ...A, kind: "hybridsig" });
  replies.push(gen);
  assert.equal(gen.ok, true);
  const id = (gen as unknown as { id: string }).id;
  replies.push(await call({ op: "list", ...A }));
  replies.push(await call({ op: "sign", ...A, id, label: "kyverify-test", message: bytesToBase64(utf8ToBytes("m")) }));
  replies.push(await call({ op: "open", ...A, id, sealed: bytesToBase64(utf8ToBytes("c")) }));
  replies.push(await call({ op: "status" }));
  const text = JSON.stringify(replies);
  for (const form of [bytesToBase64(SECRET), bytesToHex(SECRET), "THE-PRIVATE-KEY"]) {
    assert.equal(text.includes(form), false, `a reply carried the private key (${form})`);
  }
  assert.equal(text.includes("public"), true);
  // Another origin can't use it, or even see it.
  assert.deepEqual(await call({ op: "sign", ...B, id, label: "kyverify-test", message: "bQ==" }), { ok: false, error: "not-found" });
  assert.deepEqual(await call({ op: "list", ...B }), { ok: true, keys: [] });
});

test("the worker API refuses malformed requests", async () => {
  const store = new KeyStore(memoryDb(), fastKdf);
  for (const req of [
    null,
    { op: "nope" },
    { op: "generate", ...A, kind: "rsa" },
    { op: "generate", origin: "http://drive.example.com", account: "a", kind: "age" },
    { op: "generate", origin: "https://drive.example.com/path", account: "a", kind: "age" },
    { op: "generate", ...A, account: "", kind: "age" },
    { op: "generate", ...A, account: "has space", kind: "age" },
    { op: "sign", ...A, id: "../x", label: "l", message: "" },
    { op: "sign", ...A, id: "0".repeat(32), label: "l\n", message: "" },
    { op: "open", ...A, id: "0".repeat(32), sealed: "not base64!" },
    { op: "set-passphrase", passphrase: "short" },
  ]) {
    assert.deepEqual(await handleKeyRequest(store, fakeEngine, req), { ok: false, error: "invalid" }, JSON.stringify(req));
  }
});

test("a required passphrase (managed config) blocks every key use until one is set, and can't be removed", async () => {
  const store = new KeyStore(memoryDb(), fastKdf);
  const policy = { requirePassphrase: true };
  const call = (req: Record<string, unknown>) => handleKeyRequest(store, fakeEngine, { ...req, policy });
  assert.deepEqual(await call({ op: "generate", ...A, kind: "age" }), { ok: false, error: "passphrase-required" });
  const id = ((await handleKeyRequest(store, fakeEngine, { op: "generate", ...A, kind: "age" })) as unknown as { id: string }).id;
  assert.deepEqual(await call({ op: "open", ...A, id, sealed: "YQ==" }), { ok: false, error: "passphrase-required" });
  assert.deepEqual(await call({ op: "sign", ...A, id, label: "l", message: "YQ==" }), { ok: false, error: "passphrase-required" });
  assert.deepEqual(await call({ op: "status" }), { ok: true, passphraseSet: false, unlocked: true, required: true });
  assert.deepEqual(await call({ op: "set-passphrase", passphrase: "correct horse battery staple" }), { ok: true });
  assert.equal((await call({ op: "open", ...A, id, sealed: "YQ==" })).ok, true);
  assert.deepEqual(await call({ op: "remove-passphrase", current: "correct horse battery staple" }), { ok: false, error: "passphrase-required" });
});

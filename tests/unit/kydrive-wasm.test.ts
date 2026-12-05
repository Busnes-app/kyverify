/**
 * KyDrive's own vault wasm (wasm/out/kydrive-vault.wasm, pinned kydrive-server cmd/vault-browser)
 * run by KyVerify's key worker code, under Node. Needs wasm/build.sh first.
 *
 * The request signature is checked here with node:crypto against KyDrive's wire format
 * (kydrive internal/api/devicesig.go), not with KyDrive's or KyVerify's code.
 */
import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { bytesToBase64, concatBytes, sha256, utf8ToBytes } from "../../src/core/bytes.js";
import { WasmEngine } from "../../src/keys/engine.js";
import { handleKeyRequest, type KeyResponse } from "../../src/keys/handler.js";
import { KyDriveVault, loadKyDriveWasm } from "../../src/keys/kydrive.js";
import { KeyStore, passphraseBytes, type KeyDb, type StoredKey, type UnlockRecord } from "../../src/keys/store.js";

const OUT = path.resolve("wasm", "out");
const realFetch = globalThis.fetch;
globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = new URL(input instanceof Request ? input.url : String(input));
  if (url.protocol !== "file:") return realFetch(input, init);
  const type = url.pathname.endsWith(".wasm") ? "application/wasm" : "text/javascript";
  return new Response(readFileSync(url), { headers: { "content-type": type } });
}) as typeof fetch;

const asset = (file: string): URL => new URL(file, `${pathToFileURL(OUT).href}/`);
const vault = new KyDriveVault(loadKyDriveWasm(asset));
const engine = new WasmEngine(asset);

function memoryDb(): KeyDb & { keys: Map<string, StoredKey> } {
  let device: CryptoKey | undefined;
  let unlock: UnlockRecord | undefined;
  const keys = new Map<string, StoredKey>();
  return {
    keys,
    getDeviceKey: async () => device,
    putDeviceKey: async (k) => void (device = k),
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
const fastKdf = async (pass: Uint8Array, salt: Uint8Array): Promise<Uint8Array> => sha256(concatBytes(pass, salt));

const ORIGIN = "https://drive.example.com";
const USER = "0b6f2a6e-3c4d-4e5f-8a9b-0c1d2e3f4a5b";
const ORG = "5c0e7a2b-1d3f-4b6a-9c8d-7e6f5a4b3c2d";
const LINK = { token: `kyd_${"A".repeat(43)}`, user_id: USER, org_id: ORG };

/** KyDrive's check of a P-256 device signature, from devicesig.go's message format. */
function kydriveAccepts(spki: string, origin: string, method: string, uri: string, body: Uint8Array, h: Record<string, string>): boolean {
  const hex = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");
  if (h["KyDrive-Content-SHA256"] !== hex(body)) return false;
  const msg = ["kydrive-request-v1", origin, method, uri, h["KyDrive-Date"], h["KyDrive-Nonce"], hex(""), h["KyDrive-Content-SHA256"]].join("|");
  const key = createPublicKey({ key: Buffer.from(spki, "base64"), format: "der", type: "spki" });
  return verify("sha256", Buffer.from(msg), key, Buffer.from(h["KyDrive-Signature"] ?? "", "base64"));
}

const call = (store: KeyStore, req: Record<string, unknown>): Promise<KeyResponse> => handleKeyRequest(store, engine, req, vault);

test("link, sign, make the vault key, lock and reopen it, all in KyDrive's wasm", async () => {
  const db = memoryDb();
  const store = new KeyStore(db, fastKdf);
  const replies: KeyResponse[] = [];
  const run = async (req: Record<string, unknown>): Promise<KeyResponse & { ok: true }> => {
    const r = await call(store, req);
    replies.push(r);
    assert.equal(r.ok, true, JSON.stringify(r));
    return r as KeyResponse & { ok: true };
  };

  const device = await run({ op: "kydrive-device", origin: ORIGIN });
  const spki = String(device["publicKey"]);
  assert.equal((await run({ op: "kydrive-link", origin: ORIGIN, link: LINK }))["account"], USER);

  const body = utf8ToBytes('{"a":1}');
  const signed = await run({ op: "kydrive-sign", origin: ORIGIN, account: USER, method: "PUT", path: "/api/vault-keys", body: bytesToBase64(body) });
  const h = signed["headers"] as Record<string, string>;
  assert.equal(h["Authorization"], `Bearer ${LINK.token}`);
  assert.ok(kydriveAccepts(spki, ORIGIN, "PUT", "/api/vault-keys", body, h));
  assert.ok(!kydriveAccepts(spki, ORIGIN, "PUT", "/api/vault-keys?x", body, h), "the signature binds the URI");
  assert.ok(!kydriveAccepts(spki, "https://evil.example", "PUT", "/api/vault-keys", body, h), "and the origin");

  const made = await run({ op: "kydrive-create", origin: ORIGIN, account: USER });
  const pub = made["publicKey"] as { recipient: string; signing: string };
  // A retry after a later step failed gets the same key, and still one record.
  assert.deepEqual((await run({ op: "kydrive-create", origin: ORIGIN, account: USER }))["publicKey"], pub);
  assert.equal(db.keys.size, 1);
  assert.match(pub.recipient, /^age1/);
  const rec = await run({ op: "kydrive-recovery", origin: ORIGIN, account: USER });
  const again = await run({ op: "kydrive-recovery", origin: ORIGIN, account: USER });
  assert.equal(again["recovery"], rec["recovery"], "an unacknowledged recovery key comes back unchanged");

  // The stored record: a random passphrase and the bundle KyDrive sealed under it.
  const [stored] = [...db.keys.values()];
  assert.equal(stored?.kind, "kydrive");
  assert.equal(stored?.account, USER);
  const secret = await store.use({ origin: ORIGIN, account: USER }, stored!.id, async (_r, s) => JSON.parse(new TextDecoder().decode(s)) as { p: string; s: string });
  for (const r of replies) {
    const text = JSON.stringify(r);
    assert.ok(!text.includes(secret.p) && !text.includes(secret.s.slice(0, 64)), "no reply carries the stored passphrase or bundle");
  }

  // A bundle stored under another account doesn't open as that account.
  await vault.close();
  const moved = new TextEncoder().encode(JSON.stringify(secret));
  await store.put({ origin: ORIGIN, account: "mallory" }, "kydrive", "{}", moved);
  assert.equal((await call(store, { op: "kydrive-public", origin: ORIGIN, account: "mallory" })).ok, false);
  await call(store, { op: "kydrive-forget", origin: ORIGIN, account: "mallory" });

  // A fresh worker: the vault reopens from the store alone, with the same device key.
  await vault.close();
  const resigned = await run({ op: "kydrive-sign", origin: ORIGIN, account: USER, method: "GET", path: `/api/vault-keys/${USER}` });
  assert.ok(kydriveAccepts(spki, ORIGIN, "GET", `/api/vault-keys/${USER}`, new Uint8Array(0), resigned["headers"] as Record<string, string>));
  assert.deepEqual((await run({ op: "kydrive-public", origin: ORIGIN, account: USER }))["publicKey"], pub);

  // Another origin or account can't use it.
  await vault.close();
  assert.deepEqual(await call(store, { op: "kydrive-sign", origin: "https://drive.other.example", account: USER, method: "GET", path: "/api/x" }), { ok: false, error: "not-found" });
  assert.deepEqual(await call(store, { op: "kydrive-public", origin: ORIGIN, account: "mallory" }), { ok: false, error: "not-found" });

  // The recovery key restores the same vault key on a newly linked device.
  await run({ op: "kydrive-device", origin: ORIGIN });
  await run({ op: "kydrive-link", origin: ORIGIN, link: LINK });
  const restored = await run({ op: "kydrive-restore", origin: ORIGIN, account: USER, recovery: rec["recovery"], upload: rec["upload"] });
  assert.deepEqual(restored["publicKey"], pub);
  assert.equal([...db.keys.values()].filter((k) => k.kind === "kydrive").length, 1, "the new link replaces the old record");

  await run({ op: "kydrive-forget", origin: ORIGIN, account: USER });
  assert.equal(db.keys.size, 0);
});

test("a wrong recovery key, and a locked or required passphrase, store nothing", async () => {
  const db = memoryDb();
  const store = new KeyStore(db, fastKdf);
  await call(store, { op: "kydrive-device", origin: ORIGIN });
  await call(store, { op: "kydrive-link", origin: ORIGIN, link: LINK });
  const made = (await call(store, { op: "kydrive-create", origin: ORIGIN, account: USER })) as KeyResponse & { ok: true };
  const rec = (await call(store, { op: "kydrive-recovery", origin: ORIGIN, account: USER })) as KeyResponse & { ok: true };
  assert.ok(made.ok && rec.ok, JSON.stringify([made, rec]));
  db.keys.clear();

  await call(store, { op: "kydrive-device", origin: ORIGIN });
  await call(store, { op: "kydrive-link", origin: ORIGIN, link: LINK });
  const wrong = String(rec["recovery"]).replace(/^(.{8})./, (_m, a: string) => `${a}${a.endsWith("A") ? "B" : "A"}`);
  const bad = await call(store, { op: "kydrive-restore", origin: ORIGIN, account: USER, recovery: wrong, upload: rec["upload"] });
  assert.equal(bad.ok, false);
  assert.equal(db.keys.size, 0);

  // Locked: nothing is made, so nothing is left unstored in the wasm either.
  await store.setPassphrase(passphraseBytes("correct horse battery staple"));
  store.lock();
  await call(store, { op: "kydrive-device", origin: ORIGIN });
  await call(store, { op: "kydrive-link", origin: ORIGIN, link: LINK });
  assert.deepEqual(await call(store, { op: "kydrive-create", origin: ORIGIN, account: USER }), { ok: false, error: "locked" });
  await store.unlock(passphraseBytes("correct horse battery staple"));
  assert.equal((await call(store, { op: "kydrive-create", origin: ORIGIN, account: USER })).ok, true, "the same link goes on after unlock");
  assert.equal([...db.keys.values()][0]?.locked, true);

  // Lock closes the open account: nothing answers for it until unlock.
  const sign = { op: "kydrive-sign", origin: ORIGIN, account: USER, method: "GET", path: "/api/x" };
  assert.equal((await call(store, sign)).ok, true);
  assert.deepEqual(await call(store, { op: "lock" }), { ok: true });
  assert.ok(!vault.isOpen(ORIGIN, USER));
  for (const op of ["kydrive-sign", "kydrive-public", "kydrive-recovery"]) {
    assert.deepEqual(await call(store, { ...sign, op }), { ok: false, error: "locked" }, op);
  }
  await store.unlock(passphraseBytes("correct horse battery staple"));
  assert.equal((await call(store, sign)).ok, true, "it reopens after unlock");

  // Managed config requires a passphrase and none is set: every KyDrive op is refused.
  const fresh = new KeyStore(memoryDb(), fastKdf);
  assert.deepEqual(await call(fresh, { op: "kydrive-device", origin: ORIGIN, policy: { requirePassphrase: true } }), { ok: false, error: "passphrase-required" });
});

test("the worker refuses a link it didn't start, and bad paths", async () => {
  const store = new KeyStore(memoryDb(), fastKdf);
  await vault.close();
  assert.deepEqual(await call(store, { op: "kydrive-link", origin: ORIGIN, link: { ...LINK, token: "nope" } }), { ok: false, error: "invalid" });
  await call(store, { op: "kydrive-device", origin: ORIGIN });
  const other = await call(store, { op: "kydrive-link", origin: "https://drive.other.example", link: LINK });
  assert.equal(other.ok, false, "a device started for one origin can't link on another");
  await call(store, { op: "kydrive-link", origin: ORIGIN, link: LINK });
  for (const path of ["https://evil.example/api/x", "/api/../login", "/other", "/api/x#y"]) {
    assert.deepEqual(await call(store, { op: "kydrive-sign", origin: ORIGIN, account: USER, method: "GET", path }), { ok: false, error: "invalid" }, path);
  }
});

test("a failed store closes the new key, and cancelling a re-link keeps the linked account", async () => {
  const db = memoryDb();
  const store = new KeyStore(db, fastKdf);
  const commit = db.commit;
  await call(store, { op: "kydrive-device", origin: ORIGIN });
  await call(store, { op: "kydrive-link", origin: ORIGIN, link: LINK });
  db.commit = async () => {
    throw new Error("quota");
  };
  assert.equal((await call(store, { op: "kydrive-create", origin: ORIGIN, account: USER })).ok, false);
  db.commit = commit;
  assert.equal((await call(store, { op: "kydrive-create", origin: ORIGIN, account: USER })).ok, false, "a retry can't report a key that was never kept");
  assert.ok(!vault.isOpen(ORIGIN, USER));
  assert.equal(db.keys.size, 0);

  await call(store, { op: "kydrive-device", origin: ORIGIN });
  await call(store, { op: "kydrive-link", origin: ORIGIN, link: LINK });
  const made = (await call(store, { op: "kydrive-create", origin: ORIGIN, account: USER })) as KeyResponse & { ok: true };
  assert.ok(made.ok);
  // A re-link of the same account, cancelled before it makes or restores a key.
  await call(store, { op: "kydrive-device", origin: ORIGIN });
  await call(store, { op: "kydrive-link", origin: ORIGIN, link: LINK });
  assert.deepEqual(await call(store, { op: "kydrive-cancel", origin: ORIGIN, account: USER }), { ok: true });
  assert.ok(!vault.isPending(ORIGIN, USER), "the pending link is closed");
  assert.equal(db.keys.size, 1, "the linked account's record stays");
  assert.deepEqual(await call(store, { op: "kydrive-public", origin: ORIGIN, account: USER }), { ok: true, publicKey: made["publicKey"] });
});

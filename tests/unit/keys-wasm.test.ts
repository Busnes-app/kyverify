/**
 * The packaged wasm (wasm/out, built by wasm/build.sh) run by the key engine, under Node.
 * Needs wasm/build.sh first, like npm test needs npm run build.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { bytesToHex, hexToBytes, utf8ToBytes } from "../../src/core/bytes.js";
import { parseHybridPublicKey, verifyHybridSignature } from "../../src/core/hybridsig.js";
import { WasmEngine } from "../../src/keys/engine.js";
import { passphraseBytes, unwrapUnlockKey, wrapUnlockKey } from "../../src/keys/store.js";

const OUT = path.resolve("wasm", "out");
const realFetch = globalThis.fetch;
// The engine fetches its files by URL; serve file: URLs from disk as a browser would.
globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = new URL(input instanceof Request ? input.url : String(input));
  if (url.protocol !== "file:") return realFetch(input, init);
  const type = url.pathname.endsWith(".wasm") ? "application/wasm" : "text/javascript";
  return new Response(readFileSync(url), { headers: { "content-type": type } });
}) as typeof fetch;

const engine = new WasmEngine((file) => new URL(file, `${pathToFileURL(OUT).href}/`));
const VECTORS = JSON.parse(readFileSync(path.resolve("tests", "fixtures", "passphrase-vectors.json"), "utf8")) as {
  vectors: { passphrase: string; salt: string; t: number; m: number; p: number; argon2id: string; unlockKey: string; iv: string; wrapped: string }[];
};

test("Argon2id in kyvcrypto.wasm matches OpenSSL's, and the unlock-key wrap matches the vectors", async () => {
  const kdf = engine.argon2id.bind(engine);
  for (const v of VECTORS.vectors) {
    const pass = passphraseBytes(v.passphrase);
    const salt = hexToBytes(v.salt)!;
    assert.equal(bytesToHex(await kdf(pass, salt, v.t, v.m, v.p)), v.argon2id);
    const rec = await wrapUnlockKey(kdf, pass, hexToBytes(v.unlockKey)!, salt, hexToBytes(v.iv)!);
    assert.equal(bytesToHex(rec.wrapped), v.wrapped);
    assert.deepEqual([rec.t, rec.m, rec.p], [v.t, v.m, v.p]);
    assert.equal(bytesToHex(await unwrapUnlockKey(kdf, pass, rec)), v.unlockKey);
    await assert.rejects(unwrapUnlockKey(kdf, passphraseBytes(`${v.passphrase}!`), rec));
    // A stored record asking for less work than ours is refused before any derivation.
    await assert.rejects(unwrapUnlockKey(kdf, pass, { ...rec, m: 1024 }));
  }
});

test("kyvcrypto refuses out-of-range Argon2id costs", async () => {
  await assert.rejects(engine.argon2id(utf8ToBytes("p"), new Uint8Array(16), 1, (1 << 18) + 1, 1));
  await assert.rejects(engine.argon2id(utf8ToBytes("p"), new Uint8Array(4), 3, 64, 1));
});

test("hybridsig keys from pqwasm sign what the extension's own verifier accepts", async () => {
  const { publicKey, secret } = await engine.generate("hybridsig", {});
  const msg = utf8ToBytes("kyverify device record");
  const sig = await engine.sign("hybridsig", secret, "kyverify-test-v1", msg);
  const pub = (await parseHybridPublicKey(Uint8Array.from(atob(publicKey), (c) => c.charCodeAt(0))))!;
  assert.ok(pub);
  assert.equal(await verifyHybridSignature({ publicKey: pub, label: "kyverify-test-v1", message: msg, signature: sig }), true);
  assert.equal(await verifyHybridSignature({ publicKey: pub, label: "other-label", message: msg, signature: sig }), false);
});

test("X-Wing and age keys open what was sealed to their public keys", async () => {
  const g = globalThis as unknown as Record<string, Record<string, (...a: unknown[]) => unknown>>;
  const x = await engine.generate("xwing", {});
  const pub = Uint8Array.from(atob(x.publicKey), (c) => c.charCodeAt(0));
  const info = utf8ToBytes("kyverify-test"), aad = utf8ToBytes("aad"), msg = utf8ToBytes("hello x-wing");
  const sealed = g["pqwasm"]!["xwingSeal"]!(pub, info, aad, msg) as Uint8Array;
  assert.deepEqual(await engine.open("xwing", x.secret, { info, aad, sealed }), msg);
  await assert.rejects(engine.open("xwing", x.secret, { info: utf8ToBytes("other"), aad, sealed }));

  const a = await engine.generate("age", {});
  assert.match(a.publicKey, /^age1pq1/);
  const ct = g["kyvcrypto"]!["ageEncrypt"]!(a.publicKey, utf8ToBytes("hello age")) as Uint8Array;
  assert.deepEqual(await engine.open("age", a.secret, { info: new Uint8Array(0), aad: new Uint8Array(0), sealed: ct }), utf8ToBytes("hello age"));
  // Only the hybrid recipient: a classic X25519 recipient is refused, as KyDrive refuses it.
  const classic = g["kyvcrypto"]!["ageEncrypt"]!("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p", utf8ToBytes("x"));
  assert.equal(typeof (classic as { error?: unknown }).error, "string");
  // A key of one kind can't be used as another.
  await assert.rejects(engine.sign("age", a.secret, "l", msg));
  await assert.rejects(engine.open("hybridsig", a.secret, { info, aad, sealed }));
});

test("OpenPGP v6 (KyPost's gopenpgp) and Olm (KyMessages' vodozemac) keys generate", async () => {
  const pgp = await engine.generate("openpgp", { userId: { name: "Alice", email: "alice@example.com" } });
  assert.match(pgp.publicKey, /^-----BEGIN PGP PUBLIC KEY BLOCK-----/);
  assert.equal(pgp.publicKey.includes("PRIVATE"), false);
  assert.match(new TextDecoder().decode(pgp.secret), /^-----BEGIN PGP PRIVATE KEY BLOCK-----/);
  await assert.rejects(engine.generate("openpgp", {}));

  const olm = await engine.generate("olm", {});
  const keys = JSON.parse(olm.publicKey) as { curve25519: string; ed25519: string };
  assert.match(keys.curve25519, /^[A-Za-z0-9+/]{43}$/);
  assert.match(keys.ed25519, /^[A-Za-z0-9+/]{43}$/);
  assert.ok(olm.secret.length > 32);
});

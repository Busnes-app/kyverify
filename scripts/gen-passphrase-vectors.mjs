/**
 * Writes tests/fixtures/passphrase-vectors.json from implementations independent of KyVerify:
 * OpenSSL's ARGON2ID KDF (OpenSSL 3.2 or later) and node:crypto AES-256-GCM.
 * Usage: node scripts/gen-passphrase-vectors.mjs > tests/fixtures/passphrase-vectors.json
 */
import { execFileSync } from "node:child_process";
import { createCipheriv } from "node:crypto";
const hex = (b) => Buffer.from(b).toString("hex");
const seq = (start, n) => Buffer.from(Array.from({ length: n }, (_, i) => start + i));
const cases = [
  { passphrase: "correct horse battery staple", salt: seq(0, 16) },
  { passphrase: "Grüße, Krotri! ☃ unlock", salt: seq(0x80, 16) },
];
const out = [];
for (const c of cases) {
  const pass = Buffer.from(c.passphrase.normalize("NFC"), "utf8");
  const kek = Buffer.from(execFileSync("openssl", ["kdf", "-binary", "-keylen", "32", "-kdfopt", `hexpass:${hex(pass)}`, "-kdfopt", `hexsalt:${hex(c.salt)}`,
    "-kdfopt", "iter:3", "-kdfopt", "memcost:65536", "-kdfopt", "lanes:1", "-kdfopt", "threads:1", "ARGON2ID"]));
  const raw = seq(0x20, 32), iv = seq(0x40, 12);
  const g = createCipheriv("aes-256-gcm", kek, iv);
  g.setAAD(Buffer.from("kyverify-unlock/1"));
  const wrapped = Buffer.concat([g.update(raw), g.final(), g.getAuthTag()]);
  out.push({ passphrase: c.passphrase, salt: hex(c.salt), t: 3, m: 65536, p: 1, argon2id: hex(kek), unlockKey: hex(raw), iv: hex(iv), wrapped: hex(wrapped) });
}
console.log(JSON.stringify({ comment: "TEST-ONLY passphrase-wrap vectors. Argon2id from OpenSSL's ARGON2ID KDF, AES-256-GCM from node:crypto; regenerate with an independent implementation, never with the extension's own code.", vectors: out }, null, 2));

import assert from "node:assert/strict";
import test from "node:test";
import { hexToBytes, utf8ToBytes } from "../../src/core/bytes.js";
import {
  parseHybridPublicKey,
  verifyHybridSignature,
} from "../../src/core/hybridsig.js";
import { makeTestHybridKeyPair, signTestHybrid } from "../fixtures/test-keys.js";

test("hybridsig verifies valid signature and enforces both halves", async () => {
  const kp = await makeTestHybridKeyPair(0x41);
  const label = "kyverify-release-v1";
  const msg = utf8ToBytes('{"app":"kydrive-web","sequence":1}');
  const sig = await signTestHybrid(kp, label, msg);

  assert.equal(
    await verifyHybridSignature({ publicKey: kp.publicKey, label, message: msg, signature: sig }),
    true,
  );

  // Flip 1 bit in ML-DSA-65 half -> MUST fail.
  const flippedMldsa = new Uint8Array(sig);
  flippedMldsa[40] = (flippedMldsa[40] ?? 0) ^ 0x01;
  assert.equal(
    await verifyHybridSignature({
      publicKey: kp.publicKey,
      label,
      message: msg,
      signature: flippedMldsa,
    }),
    false,
  );

  // Flip 1 bit in Ed25519 half -> MUST fail.
  const flippedEd = new Uint8Array(sig);
  flippedEd[flippedEd.length - 1] = (flippedEd[flippedEd.length - 1] ?? 0) ^ 0x01;
  assert.equal(
    await verifyHybridSignature({
      publicKey: kp.publicKey,
      label,
      message: msg,
      signature: flippedEd,
    }),
    false,
  );

  // Wrong domain label -> MUST fail (prevents cross-protocol replay).
  assert.equal(
    await verifyHybridSignature({
      publicKey: kp.publicKey,
      label: "ky-key-steward-v1",
      message: msg,
      signature: sig,
    }),
    false,
  );

  // Label containing NUL byte -> MUST fail.
  assert.equal(
    await verifyHybridSignature({
      publicKey: kp.publicKey,
      label: "kyverify\x00release-v1",
      message: msg,
      signature: sig,
    }),
    false,
  );

  // Wrong public key -> MUST fail.
  const other = await makeTestHybridKeyPair(0x42);
  assert.equal(
    await verifyHybridSignature({
      publicKey: other.publicKey,
      label,
      message: msg,
      signature: sig,
    }),
    false,
  );
});

test("hybridsig rejects malformed public keys and signatures", async () => {
  const kp = await makeTestHybridKeyPair(0x43);
  assert.equal(await parseHybridPublicKey(new Uint8Array(10)), null);
  const badTag = new Uint8Array(kp.publicKey.raw);
  badTag[0] = 0x58; // 'X'
  assert.equal(await parseHybridPublicKey(badTag), null);

  const msg = utf8ToBytes("hello");
  const sig = await signTestHybrid(kp, "kyverify-release-v1", msg);
  const shortSig = sig.subarray(0, sig.length - 1);
  assert.equal(
    await verifyHybridSignature({
      publicKey: kp.publicKey,
      label: "kyverify-release-v1",
      message: msg,
      signature: shortSig,
    }),
    false,
  );
});

test("hybridsig key ID matches ky-primitives Go vector format", async () => {
  // Deterministic seeds from ky-primitives/hybridsig/testdata/vectors.json
  const mldsaSeed = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  const edSeed = hexToBytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
  assert.ok(mldsaSeed && edSeed);

  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  const { ed25519 } = await import("@noble/curves/ed25519.js");
  const { concatBytes } = await import("../../src/core/bytes.js");

  const mldsaKp = ml_dsa65.keygen(mldsaSeed);
  const edPub = ed25519.getPublicKey(edSeed);
  const rawPub = concatBytes(utf8ToBytes("mldsa65+ed25519\x00"), mldsaKp.publicKey, edPub);
  const parsed = await parseHybridPublicKey(rawPub);
  assert.ok(parsed);
  // Exact key ID from ky-primitives/hybridsig/testdata/vectors.json line 7!
  assert.equal(
    parsed.id,
    "mldsa65+ed25519:e378629f9ed132bc73255669c7c0894c4a674ea7d068bd799a6ae9c3da64286d",
  );
});

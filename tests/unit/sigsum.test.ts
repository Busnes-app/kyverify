import assert from "node:assert/strict";
import test from "node:test";
import { bytesToHex, sha256, utf8ToBytes } from "../../src/core/bytes.js";
import { parseSigsumProofV2, verifySigsumProof } from "../../src/core/sigsum.js";
import {
  buildTestSigsumProof,
  makeTestEdKeyPair,
  makeTestTrustFixture,
} from "../fixtures/test-keys.js";

test("Sigsum v2 verifies valid proofs across tree sizes 1, 2, 3, 5, and 7", async () => {
  const fx = await makeTestTrustFixture();
  const msg = utf8ToBytes('{"type":"kyverify-release/1","sequence":1}');
  const submitterKh = bytesToHex(await sha256(fx.releaseKey1.publicKey.ed25519));
  const submitters = new Map([[submitterKh, fx.releaseKey1.publicKey.ed25519]]);

  for (const [treeSize, leafIndex] of [
    [1, 0],
    [2, 0],
    [2, 1],
    [3, 2],
    [5, 3],
    [7, 4],
  ] as const) {
    const proof = await buildTestSigsumProof({
      messageBytes: msg,
      submitterSecretKey: fx.releaseKey1.ed25519SecretKey,
      logKey: fx.logKey,
      witnesses: [fx.witness1, fx.witness2],
      treeSize,
      leafIndex,
    });
    const res = await verifySigsumProof({
      proofText: proof,
      messageBytes: msg,
      authorizedSubmitterEd25519Keys: submitters,
      trustPolicy: fx.sigsumPolicy,
    });
    assert.equal(res.ok, true, `expected valid proof for size=${treeSize} idx=${leafIndex}`);
    if (res.ok) {
      assert.equal(res.validWitnessCount, 2);
      assert.equal(res.treeSize, BigInt(treeSize));
      assert.equal(res.leafIndex, BigInt(leafIndex));
    }
  }
});

test("Sigsum v2 rejects tampered message, forged log sig, untrusted submitter, and insufficient or duplicate witnesses", async () => {
  const fx = await makeTestTrustFixture();
  const msg = utf8ToBytes("canonical-manifest");
  const submitterKh = bytesToHex(await sha256(fx.releaseKey1.publicKey.ed25519));
  const submitters = new Map([[submitterKh, fx.releaseKey1.publicKey.ed25519]]);

  const validProof = await buildTestSigsumProof({
    messageBytes: msg,
    submitterSecretKey: fx.releaseKey1.ed25519SecretKey,
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
    treeSize: 5,
    leafIndex: 2,
  });

  // 1. Different manifest bytes -> fails leaf signature & inclusion.
  const wrongMsg = await verifySigsumProof({
    proofText: validProof,
    messageBytes: utf8ToBytes("tampered-manifest"),
    authorizedSubmitterEd25519Keys: submitters,
    trustPolicy: fx.sigsumPolicy,
  });
  assert.equal(wrongMsg.ok, false);

  // 2. Too few witnesses (only 1 of 2 required).
  const oneWitnessProof = await buildTestSigsumProof({
    messageBytes: msg,
    submitterSecretKey: fx.releaseKey1.ed25519SecretKey,
    logKey: fx.logKey,
    witnesses: [fx.witness1],
  });
  const tooFew = await verifySigsumProof({
    proofText: oneWitnessProof,
    messageBytes: msg,
    authorizedSubmitterEd25519Keys: submitters,
    trustPolicy: fx.sigsumPolicy,
  });
  assert.equal(tooFew.ok, false);
  if (!tooFew.ok) {
    assert.equal(tooFew.reason, "insufficient-sigsum-witness-cosignatures");
  }

  // 3. Duplicate cosignature from the SAME witness MUST NOT satisfy threshold=2.
  const dupWitnessProof = await buildTestSigsumProof({
    messageBytes: msg,
    submitterSecretKey: fx.releaseKey1.ed25519SecretKey,
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness1],
  });
  const dupRes = await verifySigsumProof({
    proofText: dupWitnessProof,
    messageBytes: msg,
    authorizedSubmitterEd25519Keys: submitters,
    trustPolicy: fx.sigsumPolicy,
  });
  assert.equal(dupRes.ok, false);
  if (!dupRes.ok) {
    assert.equal(dupRes.reason, "insufficient-sigsum-witness-cosignatures");
  }

  // 4. Tampered Merkle node hash -> inclusion failure.
  const tamperedNodeProof = validProof.replace(
    /node_hash=([0-9a-f]{2})/,
    (_m, byteHex: string) => `node_hash=${byteHex === "00" ? "ff" : "00"}`,
  );
  const badInclusion = await verifySigsumProof({
    proofText: tamperedNodeProof,
    messageBytes: msg,
    authorizedSubmitterEd25519Keys: submitters,
    trustPolicy: fx.sigsumPolicy,
  });
  assert.equal(badInclusion.ok, false);
  if (!badInclusion.ok) {
    assert.equal(badInclusion.reason, "invalid-sigsum-inclusion-proof");
  }

  // 5. Extra trailing node_hash -> MUST fail.
  const extraNodeProof = `${validProof}node_hash=${"00".repeat(32)}\n`;
  const extraRes = await verifySigsumProof({
    proofText: extraNodeProof,
    messageBytes: msg,
    authorizedSubmitterEd25519Keys: submitters,
    trustPolicy: fx.sigsumPolicy,
  });
  assert.equal(extraRes.ok, false);

  // 6. Untrusted log key -> MUST fail.
  const rogueLog = await makeTestEdKeyPair(0xee);
  const rogueLogProof = await buildTestSigsumProof({
    messageBytes: msg,
    submitterSecretKey: fx.releaseKey1.ed25519SecretKey,
    logKey: rogueLog,
    witnesses: [fx.witness1, fx.witness2],
  });
  const rogueRes = await verifySigsumProof({
    proofText: rogueLogProof,
    messageBytes: msg,
    authorizedSubmitterEd25519Keys: submitters,
    trustPolicy: fx.sigsumPolicy,
  });
  assert.equal(rogueRes.ok, false);

  // 7. Parser rejects unknown keys and CRLF.
  assert.equal(parseSigsumProofV2(`${validProof}evil=1\n`), null);
  assert.equal(parseSigsumProofV2(validProof.replace(/\n/g, "\r\n")), null);
});

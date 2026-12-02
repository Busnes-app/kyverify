import assert from "node:assert/strict";
import test from "node:test";
import { fetchAndVerifyReleasesForOrigin } from "../../src/background/manifest-fetcher.js";
import { bytesToBase64, utf8ToBytes } from "../../src/core/bytes.js";
import { canonicalizeJsonBytes } from "../../src/core/jcs.js";
import {
  ROTATION_SIGNATURE_DOMAIN,
  ROTATION_STATEMENT_TYPE,
  verifyReleaseEnvelope,
  type SignedKeyRotation,
} from "../../src/core/manifest.js";
import {
  buildTestSigsumProof,
  makeTestHybridKeyPair,
  makeTestManifest,
  makeTestTrustFixture,
  signTestHybrid,
  signTestReleaseEnvelope,
} from "../fixtures/test-keys.js";

test("verifyReleaseEnvelope accepts valid 1-of-1 and 2-of-3 releases and rejects duplicates", async () => {
  const fx = await makeTestTrustFixture();
  const manifest = await makeTestManifest({ sequence: 42, min_sequence: 39 });

  const env1 = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const ok1 = await verifyReleaseEnvelope({
    rawEnvelope: env1,
    expectedApp: "kydrive-web",
    expectedChannel: "stable",
    trustAnchors: fx.trustAnchors1of1,
    storedFloor: 0,
  });
  assert.equal(ok1.ok, true);
  if (ok1.ok) {
    assert.equal(ok1.verified.newFloor, 39);
    assert.equal(ok1.verified.officialKyRelease, true);
  }

  // Duplicate single key MUST NOT satisfy 2-of-3 threshold!
  const dupEnv = {
    ...env1,
    signatures: [env1.signatures[0]!, env1.signatures[0]!],
  };
  const dupRes = await verifyReleaseEnvelope({
    rawEnvelope: dupEnv,
    expectedApp: "kydrive-web",
    expectedChannel: "stable",
    trustAnchors: fx.trustAnchors2of3,
    storedFloor: 0,
  });
  assert.equal(dupRes.ok, false);
  if (!dupRes.ok) {
    assert.equal(dupRes.kind, "invalid-signature");
  }

  // Two distinct keys from 2-of-3 MUST pass.
  const env2 = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1, fx.releaseKey3],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const ok2 = await verifyReleaseEnvelope({
    rawEnvelope: env2,
    expectedApp: "kydrive-web",
    expectedChannel: "stable",
    trustAnchors: fx.trustAnchors2of3,
    storedFloor: 0,
  });
  assert.equal(ok2.ok, true);
});

test("verifyReleaseEnvelope rejects forged sig, wrong app/channel, missing Sigsum, and rolled-back sequence", async () => {
  const fx = await makeTestTrustFixture();
  const manifest = await makeTestManifest({ sequence: 42, min_sequence: 39 });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  // 1. Forged signature (signed by unknown key)
  const rogue = await makeTestHybridKeyPair(0x99);
  const rogueEnv = await signTestReleaseEnvelope({
    manifest,
    signers: [rogue],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const forgedRes = await verifyReleaseEnvelope({
    rawEnvelope: rogueEnv,
    expectedApp: "kydrive-web",
    expectedChannel: "stable",
    trustAnchors: fx.trustAnchors1of1,
    storedFloor: 0,
  });
  assert.equal(forgedRes.ok, false);
  if (!forgedRes.ok) assert.equal(forgedRes.kind, "invalid-signature");

  // 2. Wrong origin/app binding (valid kydrive-web manifest offered for kypost-web)
  const wrongApp = await verifyReleaseEnvelope({
    rawEnvelope: env,
    expectedApp: "kypost-web",
    expectedChannel: "stable",
    trustAnchors: fx.trustAnchors1of1,
    storedFloor: 0,
  });
  assert.equal(wrongApp.ok, false);
  if (!wrongApp.ok) assert.equal(wrongApp.kind, "origin-app-mismatch");

  // 3. Missing Sigsum proof
  const noProof = await verifyReleaseEnvelope({
    rawEnvelope: { manifest: env.manifest, signatures: env.signatures, log_proof: "" },
    expectedApp: "kydrive-web",
    expectedChannel: "stable",
    trustAnchors: fx.trustAnchors1of1,
    storedFloor: 0,
  });
  assert.equal(noProof.ok, false);

  // 4. Rolled-back below stored floor (sequence 42 < storedFloor 45)
  const rolledStored = await verifyReleaseEnvelope({
    rawEnvelope: env,
    expectedApp: "kydrive-web",
    expectedChannel: "stable",
    trustAnchors: fx.trustAnchors1of1,
    storedFloor: 45,
  });
  assert.equal(rolledStored.ok, false);
  if (!rolledStored.ok) assert.equal(rolledStored.kind, "rollback-below-floor");

  // 5. Rolled-back below package built-in floor (builtinFloor=10, sequence=9)
  const oldManifest = await makeTestManifest({ sequence: 9, min_sequence: 5 });
  const oldEnv = await signTestReleaseEnvelope({
    manifest: oldManifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const rolledBuiltin = await verifyReleaseEnvelope({
    rawEnvelope: oldEnv,
    expectedApp: "kydrive-web",
    expectedChannel: "stable",
    trustAnchors: fx.trustAnchors1of1,
    storedFloor: 0,
  });
  assert.equal(rolledBuiltin.ok, false);
  if (!rolledBuiltin.ok) assert.equal(rolledBuiltin.kind, "rollback-below-floor");
});

test("verifyReleaseEnvelope validates chained key rotation with proof of possession and Sigsum log", async () => {
  const fx = await makeTestTrustFixture();
  const next1 = await makeTestHybridKeyPair(0x71);
  const next2 = await makeTestHybridKeyPair(0x72);
  const next3 = await makeTestHybridKeyPair(0x73);

  const statement = {
    type: ROTATION_STATEMENT_TYPE,
    serial: 1,
    new_keys: [next1.publicKeyBase64, next2.publicKeyBase64, next3.publicKeyBase64],
    new_threshold: 2,
    created: "2027-01-15T12:00:00Z",
  } as const;
  const stmtBytes = canonicalizeJsonBytes(statement);

  const oldSig = await signTestHybrid(fx.releaseKey1, ROTATION_SIGNATURE_DOMAIN, stmtBytes);
  const pop1 = await signTestHybrid(next1, ROTATION_SIGNATURE_DOMAIN, stmtBytes);
  const pop2 = await signTestHybrid(next2, ROTATION_SIGNATURE_DOMAIN, stmtBytes);
  const pop3 = await signTestHybrid(next3, ROTATION_SIGNATURE_DOMAIN, stmtBytes);
  const rotProof = await buildTestSigsumProof({
    messageBytes: stmtBytes,
    submitterSecretKey: fx.releaseKey1.ed25519SecretKey,
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const validRotation: SignedKeyRotation = {
    statement,
    old_signatures: [{ key_id: fx.releaseKey1.publicKey.id, sig: bytesToBase64(oldSig) }],
    new_signatures: [
      { key_id: next1.publicKey.id, sig: bytesToBase64(pop1) },
      { key_id: next2.publicKey.id, sig: bytesToBase64(pop2) },
      { key_id: next3.publicKey.id, sig: bytesToBase64(pop3) },
    ],
    log_proof: rotProof,
  };

  const manifest = await makeTestManifest({ sequence: 50, min_sequence: 45 });
  const env = await signTestReleaseEnvelope({
    manifest,
    signers: [next1, next2],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
    submitter: next1,
  });

  // Valid chained rotation from 1-of-1 -> 2-of-3 passes!
  const ok = await verifyReleaseEnvelope({
    rawEnvelope: { ...env, rotation_chain: [validRotation] },
    expectedApp: "kydrive-web",
    expectedChannel: "stable",
    trustAnchors: fx.trustAnchors1of1,
    storedFloor: 0,
  });
  assert.equal(ok.ok, true);

  // Missing proof of possession from next3 MUST fail.
  const missingPop: SignedKeyRotation = {
    ...validRotation,
    new_signatures: validRotation.new_signatures.slice(0, 2),
  };
  const badPop = await verifyReleaseEnvelope({
    rawEnvelope: { ...env, rotation_chain: [missingPop] },
    expectedApp: "kydrive-web",
    expectedChannel: "stable",
    trustAnchors: fx.trustAnchors1of1,
    storedFloor: 0,
  });
  assert.equal(badPop.ok, false);
  if (!badPop.ok) assert.equal(badPop.kind, "invalid-rotation");
});

test("fetchAndVerifyReleasesForOrigin raises floor from feed so app server cannot serve rolled-back release", async () => {
  const fx = await makeTestTrustFixture();
  const oldManifest = await makeTestManifest({
    sequence: 40,
    min_sequence: 35,
    scriptBytes: utf8ToBytes("console.log('old');"),
  });
  const newManifest = await makeTestManifest({
    sequence: 45,
    min_sequence: 43,
    scriptBytes: utf8ToBytes("console.log('new');"),
  });
  const oldEnv = await signTestReleaseEnvelope({
    manifest: oldManifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });
  const newEnv = await signTestReleaseEnvelope({
    manifest: newManifest,
    signers: [fx.releaseKey1],
    logKey: fx.logKey,
    witnesses: [fx.witness1, fx.witness2],
  });

  const fakeFetch = async (url: string): Promise<Response> => {
    if (url.includes("/releases/kydrive-web/stable.json")) {
      return new Response(JSON.stringify(newEnv), { status: 200 });
    }
    // Hostile app server serves old release #40 (< newEnv.min_sequence 43).
    return new Response(JSON.stringify(oldEnv), { status: 200 });
  };

  const res = await fetchAndVerifyReleasesForOrigin({
    enrolled: {
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      channel: "stable",
      source: "builtin",
    },
    trustAnchors: fx.trustAnchors1of1,
    currentFloor: 10,
    currentHighestSeen: 0,
    cachedEnvelopes: [],
    feedBaseUrl: "https://releases.example.test/releases",
    fetchFn: fakeFetch,
  });

  assert.equal(res.updatedFloor, 43);
  assert.equal(res.accepted.length, 1);
  assert.equal(res.accepted[0]?.manifest.sequence, 45);
  assert.ok(res.failures.some((f) => f.kind === "rollback-below-floor"));
});

test("fetchAndVerifyReleasesForOrigin cancels oversized streaming manifest responses at 512 KiB", async () => {
  const fx = await makeTestTrustFixture();
  let chunksPulled = 0;
  let cancelled = false;

  const fakeFetch = async (): Promise<Response> => {
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (chunksPulled >= 100) {
          controller.close();
          return;
        }
        chunksPulled += 1;
        controller.enqueue(new Uint8Array(16 * 1024).fill(0x20));
      },
      cancel() {
        cancelled = true;
      },
    });
    return new Response(stream, { status: 200 });
  };

  const res = await fetchAndVerifyReleasesForOrigin({
    enrolled: {
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      channel: "stable",
      source: "builtin",
    },
    trustAnchors: fx.trustAnchors1of1,
    currentFloor: 10,
    currentHighestSeen: 0,
    cachedEnvelopes: [],
    feedBaseUrl: "https://releases.example.test/releases",
    fetchFn: fakeFetch,
  });

  assert.equal(res.accepted.length, 0);
  assert.equal(cancelled, true, "oversized stream must be cancelled");
  // Two sources attempted (feed + well-known); each must stop right past 512 KiB (33 * 16 KiB),
  // never pulling anywhere near 2 * 100 = 200 chunks.
  assert.ok(chunksPulled <= 70, `expected early stream cancel, got ${chunksPulled} chunks pulled`);
});

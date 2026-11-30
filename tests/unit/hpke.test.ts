import assert from "node:assert/strict";
import test from "node:test";
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  hexToBytes,
  utf8ToBytes,
} from "../../src/core/bytes.js";
import {
  deriveX25519KeyPair,
  hpkeOpenBase,
  hpkeSealBase,
  REPORT_HPKE_INFO,
  sealZentriReport,
} from "../../src/core/hpke.js";

test("RFC 9180 Appendix A.1.1-style Base mode X25519/HKDF-SHA256/AES-256-GCM roundtrip and key derivation", async () => {
  // RFC 9180 Appendix A.1.1 DeriveKeyPair IKM and expected X25519 public/private keys
  const ikmE = hexToBytes("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234");
  const ikmR = hexToBytes("6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037");
  assert.ok(ikmE && ikmR);

  const kpE = await deriveX25519KeyPair(ikmE);
  const kpR = await deriveX25519KeyPair(ikmR);

  // Exact RFC 9180 Appendix A.1.1 derived keys for DHKEM(X25519, HKDF-SHA256):
  assert.equal(
    bytesToHex(kpE.privateKey),
    "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
  );
  assert.equal(
    bytesToHex(kpE.publicKey),
    "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
  );
  assert.equal(
    bytesToHex(kpR.privateKey),
    "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
  );
  assert.equal(
    bytesToHex(kpR.publicKey),
    "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
  );

  const info = hexToBytes("4f6465206f6e2061204772656369616e2055726e")!;
  const aad = hexToBytes("436f756e742d30")!;
  const pt = hexToBytes("4265617574792069732074727574682c20747275746820626561757479")!;

  const { enc, ciphertext } = await hpkeSealBase({
    recipientPublicKey: kpR.publicKey,
    plaintext: pt,
    info,
    aad,
    ephemeralPrivateKey: kpE.privateKey,
  });
  assert.equal(bytesToHex(enc), bytesToHex(kpE.publicKey));

  const opened = await hpkeOpenBase({
    recipientPrivateKey: kpR.privateKey,
    enc,
    ciphertext,
    info,
    aad,
  });
  assert.deepEqual(opened, pt);
});

test("sealZentriReport seals report payload and rejects wrong key or tampered ciphertext", async () => {
  const recipient = await deriveX25519KeyPair(new Uint8Array(32).fill(0x5a));
  const wrongRecipient = await deriveX25519KeyPair(new Uint8Array(32).fill(0x5b));

  const plaintext = utf8ToBytes('{"type":"kyverify-report/1","kind":"hash-mismatch"}');
  const sealed = await sealZentriReport({
    keyId: "test-report-key-1",
    recipientPublicKeyBase64: bytesToBase64(recipient.publicKey),
    payloadJsonBytes: plaintext,
  });

  const encBytes = base64ToBytes(sealed.enc)!;
  const ctBytes = base64ToBytes(sealed.ciphertext)!;
  const aad = utf8ToBytes("kyverify-report/1:test-report-key-1");

  const opened = await hpkeOpenBase({
    recipientPrivateKey: recipient.privateKey,
    enc: encBytes,
    ciphertext: ctBytes,
    info: REPORT_HPKE_INFO,
    aad,
  });
  assert.deepEqual(opened, plaintext);

  // Wrong recipient key MUST fail.
  await assert.rejects(() =>
    hpkeOpenBase({
      recipientPrivateKey: wrongRecipient.privateKey,
      enc: encBytes,
      ciphertext: ctBytes,
      info: REPORT_HPKE_INFO,
      aad,
    }),
  );

  // Tampered ciphertext MUST fail.
  const tampered = new Uint8Array(ctBytes);
  tampered[0] = (tampered[0] ?? 0) ^ 0xff;
  await assert.rejects(() =>
    hpkeOpenBase({
      recipientPrivateKey: recipient.privateKey,
      enc: encBytes,
      ciphertext: tampered,
      info: REPORT_HPKE_INFO,
      aad,
    }),
  );

  // Wrong AAD (swapped key_id) MUST fail.
  await assert.rejects(() =>
    hpkeOpenBase({
      recipientPrivateKey: recipient.privateKey,
      enc: encBytes,
      ciphertext: ctBytes,
      info: REPORT_HPKE_INFO,
      aad: utf8ToBytes("kyverify-report/1:other-key"),
    }),
  );
});

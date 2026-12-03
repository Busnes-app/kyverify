// The extension's verifier must accept what the Go release tool signs and logs
// (release/, spec §1). release/testdata/interop holds a TEST-ONLY envelope made by
// `go test ./release -run TestInteropGolden -update`: hybridsig from ky-primitives,
// logged through sigsum-go to an in-memory log with two witnesses.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { hexKey } from "../../src/config/pins.js";
import { bytesToHex, sha256 } from "../../src/core/bytes.js";
import { verifyReleaseEnvelope, type TrustAnchors } from "../../src/core/manifest.js";

const DIR = "release/testdata/interop";

async function anchors(): Promise<TrustAnchors> {
  const policy = readFileSync(`${DIR}/sigsum.policy`, "utf8");
  const keyMap = async (kind: string): Promise<Map<string, Uint8Array>> => {
    const out = new Map<string, Uint8Array>();
    for (const line of policy.split("\n")) {
      const f = line.split(" ");
      const hex = kind === "log" ? f[1] : f[2];
      if (f[0] === kind && hex !== undefined) {
        const key = hexKey(hex);
        out.set(bytesToHex(await sha256(key)), key);
      }
    }
    return out;
  };
  return {
    releasePublicKeysBase64: [readFileSync(`${DIR}/release.pub`, "utf8").trim()],
    releaseSignatureThreshold: 1,
    isOfficialKyTrustAnchor: true,
    sigsum: {
      logPublicKeys: await keyMap("log"),
      witnessPublicKeys: await keyMap("witness"),
      witnessThreshold: 2,
    },
    builtinFloors: {},
  };
}

function envelope(): Record<string, unknown> {
  return JSON.parse(readFileSync(`${DIR}/envelope.json`, "utf8")) as Record<string, unknown>;
}

test("a Go-signed, sigsum-go-logged envelope verifies in the extension", async () => {
  const res = await verifyReleaseEnvelope({
    rawEnvelope: envelope(),
    expectedApp: "kydrive-web",
    expectedChannel: "stable",
    trustAnchors: await anchors(),
    storedFloor: 0,
  });
  assert.equal(res.ok, true, res.ok ? "" : res.reason);
  if (res.ok) {
    assert.equal(res.verified.manifest.sequence, 42);
    assert.equal(res.verified.validWitnessCount, 2);
  }
});

test("the same envelope fails with a changed manifest or a dropped cosignature", async () => {
  const trust = await anchors();
  const changed = envelope();
  (changed["manifest"] as Record<string, unknown>)["sequence"] = 43;
  const dropped = envelope();
  const proof = dropped["log_proof"] as string;
  dropped["log_proof"] = proof.replace(/^cosignature=.*\n/m, "");
  assert.notEqual(dropped["log_proof"], proof);

  for (const [name, raw, kind] of [
    ["changed manifest", changed, "invalid-signature"],
    ["one cosignature", dropped, "invalid-sigsum-proof"],
  ] as const) {
    const res = await verifyReleaseEnvelope({
      rawEnvelope: raw,
      expectedApp: "kydrive-web",
      expectedChannel: "stable",
      trustAnchors: trust,
      storedFloor: 0,
    });
    assert.equal(res.ok, false, name);
    if (!res.ok) {
      assert.equal(res.kind, kind, name);
    }
  }
});

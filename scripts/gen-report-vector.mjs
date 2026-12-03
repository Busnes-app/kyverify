// Seals a TEST-ONLY report with the extension's own code (src/core) for the report
// endpoint's interop test. Run from the repo root: node scripts/gen-report-vector.mjs "$PWD"
import * as esbuild from "esbuild";
import { rmSync, writeFileSync } from "node:fs";
const root = process.argv[2];
const out = await esbuild.build({
  stdin: { contents: `
    import { x25519 } from "@noble/curves/ed25519.js";
    import { sealZentriReport } from "./src/core/hpke.ts";
    import { buildZentriReportPayload } from "./src/core/report.ts";
    import { bytesToBase64, utf8ToBytes } from "./src/core/bytes.ts";
    export async function gen() {
      const priv = new Uint8Array(32).fill(0x42); // TEST ONLY
      const pub = x25519.getPublicKey(priv);
      const payload = buildZentriReportPayload({
        record: { origin: "https://drive.krotri.app", app: "kydrive-web", channel: "stable", kind: "hash-mismatch",
          resources: [{ path: "/assets/index-3f9a.js?x=1#k", expected: "sha384-" + "A".repeat(64), observed: "sha384-" + "B".repeat(64) }] },
        sequence: 42, kyverifyVersion: "0.1.0", browserName: "firefox", browserVersion: "161.0.1",
      });
      const sealed = await sealZentriReport({ keyId: "test-report-1", recipientPublicKeyBase64: bytesToBase64(pub), payloadJsonBytes: utf8ToBytes(JSON.stringify(payload)) });
      return { sealed, payload, key: { type: "kyverify-report-key/1", key_id: "test-report-1", private_key: bytesToBase64(priv) } };
    }`, resolveDir: root, loader: "ts" },
  bundle: true, format: "esm", platform: "node", write: false,
});
writeFileSync(`${root}/.gen-report.mjs`, out.outputFiles[0].text);
const { gen } = await import(`${root}/.gen-report.mjs`);
const r = await gen();
rmSync(`${root}/.gen-report.mjs`);
const d = `${root}/reports/testdata`;
writeFileSync(`${d}/sealed-report.json`, JSON.stringify(r.sealed, null, 2) + "\n");
writeFileSync(`${d}/payload.json`, JSON.stringify(r.payload, null, 2) + "\n");
writeFileSync(`${d}/test-report-key.json`, JSON.stringify(r.key, null, 2) + "\n");

import assert from "node:assert/strict";
import test from "node:test";
import { sendEnterpriseReport, sendOptInZentriReport } from "../../src/background/reporting.js";
import { DEFAULT_REPORT_ENDPOINT_PINS, type ReportEndpointPins } from "../../src/config/pins.js";
import { base64ToBytes, bytesToBase64, bytesToUtf8, utf8ToBytes } from "../../src/core/bytes.js";
import { deriveX25519KeyPair, hpkeOpenBase, REPORT_HPKE_INFO } from "../../src/core/hpke.js";
import { EMPTY_MANAGED_CONFIG, parseManagedConfig } from "../../src/core/managed-config.js";
import {
  buildZentriReportPayload,
  isEligibleForZentriReport,
  sanitizeResourcePath,
  type LocalMismatchRecord,
  type RateLimitEntry,
} from "../../src/core/report.js";

function makeRecord(overrides?: Partial<LocalMismatchRecord>): LocalMismatchRecord {
  return {
    id: "local-id-1",
    origin: "https://drive.krotri.app",
    app: "kydrive-web",
    channel: "stable",
    releaseVersion: "2026.12.1",
    sequence: 42,
    kind: "hash-mismatch",
    resources: [
      {
        path: "https://drive.krotri.app/assets/index-3f9a.js?session=secret-token#guestKey=private",
        expected: "sha384-expected",
        observed: "sha384-observed",
      },
    ],
    detail: "sha384 mismatch",
    officialKyRelease: true,
    createdAt: "2026-12-01T12:34:56.000Z",
    enterpriseSent: false,
    zentriStatus: "pending-ask",
    ...overrides,
  };
}

test("sanitizeResourcePath strips query strings (tokens) and fragments (guest keys)", () => {
  assert.equal(
    sanitizeResourcePath("https://drive.krotri.app/assets/app.js?token=abc#key=xyz"),
    "/assets/app.js",
  );
  assert.equal(sanitizeResourcePath("/vault/open?user=alice#secretKey"), "/vault/open");
});

test("buildZentriReportPayload emits ONLY exact §3 fields with zero user data or timestamps", () => {
  const rec = makeRecord();
  const payload = buildZentriReportPayload({
    record: rec,
    sequence: 42,
    kyverifyVersion: "0.1.0",
    browserName: "firefox",
    browserVersion: "151.0.4",
  });
  assert.ok(payload);

  const keys = Object.keys(payload).sort();
  assert.deepEqual(keys, [
    "app",
    "browser",
    "channel",
    "kind",
    "kyverify_version",
    "origin",
    "report_id",
    "resources",
    "sequence",
    "type",
  ]);
  assert.equal(payload.type, "kyverify-report/1");
  assert.equal(payload.browser.name, "firefox");
  assert.equal(payload.browser.version, "151");
  assert.equal(payload.resources[0]?.path, "/assets/index-3f9a.js");
  assert.equal(JSON.stringify(payload).includes("secret-token"), false);
  assert.equal(JSON.stringify(payload).includes("guestKey"), false);
  assert.equal(JSON.stringify(payload).includes("2026-12-01"), false);

  // Fresh random report_id on every call (not linkable across reports).
  const payload2 = buildZentriReportPayload({
    record: rec,
    sequence: 42,
    kyverifyVersion: "0.1.0",
    browserName: "firefox",
    browserVersion: "151.0.4",
  });
  assert.ok(payload2);
  assert.notEqual(payload.report_id, payload2.report_id);
});

test("Krotri report eligibility enforces official release rule and managed zentri_reports=off", () => {
  const official = makeRecord({ officialKyRelease: true });
  const managedOff = parseManagedConfig({ zentri_reports: "off" });

  assert.equal(
    isEligibleForZentriReport({
      record: official,
      managedConfig: managedOff,
      highestSeenSequence: 42,
    }).eligible,
    false,
  );

  // Non-official release key MUST NOT be offered.
  const unofficial = makeRecord({
    origin: "https://drive.selfhosted.example",
    officialKyRelease: false,
  });
  assert.equal(
    isEligibleForZentriReport({
      record: unofficial,
      managedConfig: EMPTY_MANAGED_CONFIG,
      highestSeenSequence: 42,
    }).eligible,
    false,
  );

  // Missing manifest offered on built-in hosted Krotri origin, NOT on self-hosted.
  const missingHosted = makeRecord({
    origin: "https://drive.krotri.app",
    kind: "missing-manifest",
    officialKyRelease: false,
    sequence: null,
  });
  const hostedRes = isEligibleForZentriReport({
    record: missingHosted,
    managedConfig: EMPTY_MANAGED_CONFIG,
    highestSeenSequence: 41,
  });
  assert.equal(hostedRes.eligible, true);
  if (hostedRes.eligible) assert.equal(hostedRes.sequence, 41);

  const missingSelfHosted = makeRecord({
    origin: "https://drive.selfhosted.example",
    kind: "missing-manifest",
    officialKyRelease: false,
    sequence: null,
  });
  assert.equal(
    isEligibleForZentriReport({
      record: missingSelfHosted,
      managedConfig: EMPTY_MANAGED_CONFIG,
      highestSeenSequence: 41,
    }).eligible,
    false,
  );
});

test("an unprovisioned hosted reports endpoint sends nothing even after opt-in", async () => {
  assert.deepEqual(await sendOptInZentriReport({
    record: makeRecord(),
    managedConfig: EMPTY_MANAGED_CONFIG,
    highestSeenSequence: 42,
    rateHistory: [],
    pins: DEFAULT_REPORT_ENDPOINT_PINS,
    kyverifyVersion: "0.1.0",
    browserName: "firefox",
    browserVersion: "151.0",
    fetchFn: async () => assert.fail("must not contact the endpoint before provisioning"),
  }), { status: "blocked", reason: "report-public-key-unprovisioned" });
});

test("sendOptInZentriReport seals with HPKE, enforces 1/origin-release and 5/day rate limits, and checks SPKI pin", async () => {
  const kp = await deriveX25519KeyPair(new Uint8Array(32).fill(0x2a));
  const pins: ReportEndpointPins = {
    endpointUrl: "https://reports.krotri.app/v1/report",
    primaryKey: { keyId: "test-rpt-1", publicKeyBase64: bytesToBase64(kp.publicKey) },
    backupKey: null,
    spkiSha256Pins: [],
  };

  const sentBodies: string[] = [];
  const fakeFetch = async (_url: string, init?: RequestInit): Promise<Response> => {
    assert.equal(init?.credentials, "omit");
    assert.equal(init?.redirect, "error");
    assert.equal(init?.referrerPolicy, "no-referrer");
    sentBodies.push(String(init?.body ?? ""));
    return new Response("ignored", { status: 202 });
  };

  let history: readonly RateLimitEntry[] = [];
  const now = 1_800_000_000_000;

  // 1st send succeeds and decrypts to exact minimal payload.
  const first = await sendOptInZentriReport({
    record: makeRecord({ sequence: 42 }),
    managedConfig: EMPTY_MANAGED_CONFIG,
    highestSeenSequence: 42,
    rateHistory: history,
    pins,
    kyverifyVersion: "0.1.0",
    browserName: "chrome",
    browserVersion: "141.0.7000.1",
    nowMs: now,
    fetchFn: fakeFetch,
  });
  assert.equal(first.status, "sent");
  assert.equal(sentBodies.length, 1);

  const wire = JSON.parse(sentBodies[0]!) as {
    key_id: string;
    enc: string;
    ciphertext: string;
  };
  const decrypted = await hpkeOpenBase({
    recipientPrivateKey: kp.privateKey,
    enc: base64ToBytes(wire.enc)!,
    ciphertext: base64ToBytes(wire.ciphertext)!,
    info: REPORT_HPKE_INFO,
    aad: utf8ToBytes(`kyverify-report/1:${wire.key_id}`),
  });
  const decoded = JSON.parse(bytesToUtf8(decrypted)) as { origin: string; browser: { version: string } };
  assert.equal(decoded.origin, "https://drive.krotri.app");
  assert.equal(decoded.browser.version, "141");

  if (first.status !== "sent") throw new Error("unreachable");
  history = first.updatedHistory;

  // Duplicate for SAME origin+release within 24h MUST be rate-limited!
  const dup = await sendOptInZentriReport({
    record: makeRecord({ sequence: 42 }),
    managedConfig: EMPTY_MANAGED_CONFIG,
    highestSeenSequence: 42,
    rateHistory: history,
    pins,
    kyverifyVersion: "0.1.0",
    browserName: "chrome",
    browserVersion: "141",
    nowMs: now + 1000,
    fetchFn: fakeFetch,
  });
  assert.equal(dup.status, "rate-limited");
  assert.equal(sentBodies.length, 1);

  // Send 4 more distinct releases -> reaches daily cap of 5.
  for (const seq of [43, 44, 45, 46]) {
    const res = await sendOptInZentriReport({
      record: makeRecord({ sequence: seq }),
      managedConfig: EMPTY_MANAGED_CONFIG,
      highestSeenSequence: seq,
      rateHistory: history,
      pins,
      kyverifyVersion: "0.1.0",
      browserName: "chrome",
      browserVersion: "141",
      nowMs: now + seq * 1000,
      fetchFn: fakeFetch,
    });
    assert.equal(res.status, "sent");
    if (res.status === "sent") history = res.updatedHistory;
  }

  // 6th report within 24h MUST be blocked by total daily cap of 5!
  const sixth = await sendOptInZentriReport({
    record: makeRecord({ sequence: 47 }),
    managedConfig: EMPTY_MANAGED_CONFIG,
    highestSeenSequence: 47,
    rateHistory: history,
    pins,
    kyverifyVersion: "0.1.0",
    browserName: "chrome",
    browserVersion: "141",
    nowMs: now + 60_000,
    fetchFn: fakeFetch,
  });
  assert.equal(sixth.status, "rate-limited");
  assert.equal(sentBodies.length, 5);

  // Firefox SPKI pin mismatch blocks sending even after window resets.
  const spkiBlocked = await sendOptInZentriReport({
    record: makeRecord({ sequence: 48 }),
    managedConfig: EMPTY_MANAGED_CONFIG,
    highestSeenSequence: 48,
    rateHistory: [],
    pins,
    kyverifyVersion: "0.1.0",
    browserName: "firefox",
    browserVersion: "151",
    spkiPinBroken: true,
    fetchFn: fakeFetch,
  });
  assert.equal(spkiBlocked.status, "blocked");
});

test("sendEnterpriseReport sends to managed HTTPS endpoint only", async () => {
  let received = "";
  const cfg = parseManagedConfig({
    report_endpoint: "https://secops.corp.example/api/mismatch",
  });
  const ok = await sendEnterpriseReport({
    record: makeRecord(),
    managedConfig: cfg,
    fetchFn: async (url, init) => {
      assert.equal(url, "https://secops.corp.example/api/mismatch");
      received = String(init?.body ?? "");
      return new Response("", { status: 202 });
    },
  });
  assert.equal(ok, true);
  assert.ok(received.includes("hash-mismatch"));

  // Without report_endpoint nothing leaves the browser.
  let called = false;
  const none = await sendEnterpriseReport({
    record: makeRecord(),
    managedConfig: EMPTY_MANAGED_CONFIG,
    fetchFn: async () => {
      called = true;
      return new Response("", { status: 202 });
    },
  });
  assert.equal(none, false);
  assert.equal(called, false);
});

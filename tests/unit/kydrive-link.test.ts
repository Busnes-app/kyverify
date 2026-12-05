/**
 * The background's KyDrive link flow (kydrive-link.ts) against a fake KyDrive behind the relay,
 * and the relay's own checks (protocol/relay.ts).
 */
import assert from "node:assert/strict";
import test from "node:test";
import { KyDriveLink, type KyDriveLinkDeps } from "../../src/background/kydrive-link.js";
import { PRODUCT_NAME } from "../../src/config/brand.js";
import { base64ToBytes, bytesToBase64, bytesToBase64Url, sha256, utf8ToBytes } from "../../src/core/bytes.js";
import { isBackgroundSender, parseRelayFetch, parseRelayPageKey, RELAY_FETCH, type RelayFetch } from "../../src/protocol/relay.js";

const ORIGIN = "https://drive.example.com";
const USER = "u-1";
const KEY = { recipient: "age1abc", signing: "sig" };
const TAB = 7;

type Reply = { status: number; body?: unknown };

/** A fake KyDrive and key worker; `routes` overrides one answer. */
function harness(routes: Record<string, (req: RelayFetch, body: string) => Reply> = {}) {
  const calls: string[] = [];
  const keyOps: Record<string, unknown>[] = [];
  let verified: string | null = ORIGIN;
  let enrolled: typeof KEY | null = null;
  let challenge = "";
  let pageKey = true;
  const fake: Record<string, (req: RelayFetch, body: string) => Reply> = {
    "POST /api/devices/approve": (_r, body) => {
      const b = JSON.parse(body) as Record<string, string>;
      challenge = b["challenge"] ?? "";
      assert.equal(b["platform"], "vault-browser");
      assert.equal(b["name"], PRODUCT_NAME);
      return { status: 200, body: { redirect: `${b["redirect"]}?code=c0de&state=${b["state"]}` } };
    },
    "POST /api/vault-browser/token": () => ({ status: 200, body: { token: `kyd_${"x".repeat(20)}`, user_id: USER, org_id: "o-1", user: "alice" } }),
    [`GET /api/vault-keys/${USER}`]: () => (enrolled === null ? { status: 404, body: { error: "not found" } } : { status: 200, body: enrolled }),
    "PUT /api/vault-keys": (_r, body) => {
      enrolled = JSON.parse(body) as typeof KEY;
      return { status: 200, body: {} };
    },
    "POST /api/vault-recovery": () => ({ status: 200, body: {} }),
    "GET /api/vault-recovery": () => ({ status: 200, body: { record: {} } }),
    "GET /api/devices": () => ({
      status: 200,
      body: [
        { id: "d1", name: "Web browser", platform: "vault-browser", created: "2026-12-01" },
        { id: "d2", name: PRODUCT_NAME, platform: "vault-browser", created: "2026-12-05" },
        { id: "d3", name: "Laptop", platform: "linux", created: "2026-11-01" },
      ],
    }),
    "DELETE /api/devices/d1?wipe=false": () => ({ status: 200, body: { wipe: false } }),
    ...routes,
  };
  const deps: KyDriveLinkDeps = {
    verifiedOrigin: () => verified,
    keyCore: async (req) => {
      keyOps.push(req);
      switch (req["op"]) {
        case "kydrive-device":
          return { ok: true, publicKey: "SPKI" };
        case "kydrive-link":
          return { ok: true, account: (req["link"] as { user_id: string }).user_id };
        case "kydrive-sign":
          return { ok: true, headers: { Authorization: "Bearer kyd_x", "KyDrive-Signature": "s" } };
        case "kydrive-create":
        case "kydrive-restore":
          return { ok: true, publicKey: KEY };
        case "kydrive-recovery":
          return { ok: true, recovery: "RECOVERY-KEY", upload: { record: {} } };
        default:
          return { ok: true };
      }
    },
    relay: async (_tab, msg) => {
      assert.equal(msg.origin, verified, "every relay request names the origin just checked");
      if (msg.type !== RELAY_FETCH) {
        const present = pageKey;
        if (msg.clear) pageKey = false;
        return { ok: true, present };
      }
      const body = msg.body === undefined ? "" : new TextDecoder().decode(base64ToBytes(msg.body)!);
      const key = `${msg.method} ${msg.path}`;
      calls.push(`${key}${msg.session ? " +session" : ""}`);
      if (key === "POST /api/vault-browser/token") {
        const form = new URLSearchParams(body);
        const want = bytesToBase64Url(await sha256(utf8ToBytes(form.get("verifier") ?? "")));
        if (want !== challenge || form.get("publicKey") !== "SPKI") return { ok: true, status: 400, body: bytesToBase64(utf8ToBytes("{}")) };
      }
      const r = fake[key]?.(msg, body) ?? { status: 404, body: {} };
      return { ok: true, status: r.status, body: bytesToBase64(utf8ToBytes(JSON.stringify(r.body ?? {}))) };
    },
  };
  return {
    link: new KyDriveLink(deps),
    calls,
    keyOps,
    setVerified: (v: string | null) => void (verified = v),
    enrolled: () => enrolled,
    setEnrolled: (k: typeof KEY | null) => void (enrolled = k),
    pageKey: () => pageKey,
  };
}

test("a new account: approve with the session, redeem with PKCE, make, enroll and register recovery", async () => {
  const h = harness();
  const started = await h.link.start(TAB);
  assert.deepEqual(started, { ok: true, origin: ORIGIN, account: USER, name: "alice", existing: false });
  // Only the approval carries the session cookie; device requests are signed instead.
  assert.deepEqual(h.calls, ["POST /api/devices/approve +session", "POST /api/vault-browser/token", `GET /api/vault-keys/${USER}`]);
  const made = await h.link.create(TAB);
  assert.equal(made.ok, true);
  assert.equal(made["recovery"], "RECOVERY-KEY");
  assert.match(String(made["fingerprint"]), /^[0-9a-f]{64}$/);
  assert.deepEqual(h.enrolled(), KEY);
  assert.ok(h.keyOps.some((o) => o["op"] === "kydrive-recovery-done"));
  assert.deepEqual(await h.link.create(TAB), { ok: false, error: "no-link" }, "a link is used once");

  const pd = await h.link.pageDevices(TAB, USER);
  assert.deepEqual(pd, { ok: true, pageKey: true, devices: [{ id: "d1", name: "Web browser", created: "2026-12-01" }] });
  assert.deepEqual(await h.link.removePageDevice(TAB, USER, "d1"), { ok: true });
  assert.equal(h.pageKey(), false, "the page's own key is deleted too");
  assert.deepEqual(await h.link.removePageDevice(TAB, USER, "../x"), { ok: false, error: "invalid" });
});

test("an existing account opens with its recovery key, and a mismatched key is forgotten", async () => {
  const h = harness();
  h.setEnrolled(KEY);
  assert.equal((await h.link.start(TAB))["existing"], true);
  assert.deepEqual(await h.link.create(TAB), { ok: false, error: "no-link" }, "no new key over an existing one");
  assert.equal((await h.link.restore(TAB, " RECOVERY ")).ok, true);
  assert.equal(h.keyOps.find((o) => o["op"] === "kydrive-restore")?.["recovery"], "RECOVERY");

  const m = harness();
  m.setEnrolled({ recipient: "age1other", signing: "x" });
  await m.link.start(TAB);
  assert.deepEqual(await m.link.restore(TAB, "RECOVERY"), { ok: false, error: "key-mismatch" });
  assert.ok(m.keyOps.some((o) => o["op"] === "kydrive-forget"));

  // Another device enrolls a different key between start's check and create's.
  let raced = false;
  const r = harness({
    "PUT /api/vault-keys": () => {
      raced = true;
      return { status: 409, body: {} };
    },
  });
  await r.link.start(TAB);
  r.setEnrolled({ recipient: "age1other", signing: "x" });
  assert.deepEqual(await r.link.create(TAB), { ok: false, error: "key-mismatch" });
  assert.equal(raced, false, "the enrolled key is checked, not overwritten");
  assert.ok(r.keyOps.some((o) => o["op"] === "kydrive-forget"), "the unenrolled new key is forgotten");
  assert.deepEqual(await r.link.create(TAB), { ok: false, error: "no-link" });

  // A transient failure after the PUT keeps the key: it may be enrolled, with no recovery key yet.
  let gets = 0;
  const t = harness({ [`GET /api/vault-keys/${USER}`]: () => (++gets < 3 ? { status: 404, body: {} } : { status: 500, body: {} }) });
  await t.link.start(TAB);
  assert.equal((await t.link.create(TAB)).ok, false);
  assert.ok(t.keyOps.some((o) => o["op"] === "kydrive-create"));
  assert.ok(!t.keyOps.some((o) => o["op"] === "kydrive-forget"));
});

test("refusals: unverified tab, step-up, a wrong state or redirect, a navigation mid-link", async () => {
  const h = harness();
  h.setVerified(null);
  assert.deepEqual(await h.link.start(TAB), { ok: false, error: "not-verified" });
  assert.equal(h.calls.length + h.keyOps.length, 0, "nothing is sent for an unverified tab");

  const s = harness({ "POST /api/devices/approve": () => ({ status: 403, body: { code: "step_up_required", method: "password" } }) });
  assert.deepEqual(await s.link.start(TAB), { ok: false, error: "step-up", method: "password" });

  for (const redirect of [`${ORIGIN}/?code=c&state=WRONG`, `https://evil.example/?code=c&state=`, `${ORIGIN}/?state=`]) {
    const r = harness({
      "POST /api/devices/approve": (_q, body) => {
        const state = (JSON.parse(body) as { state: string }).state;
        return { status: 200, body: { redirect: redirect.endsWith("state=") ? redirect + state : redirect } };
      },
    });
    assert.deepEqual(await r.link.start(TAB), { ok: false, error: "failed" }, redirect);
    assert.ok(!r.keyOps.some((o) => o["op"] === "kydrive-device"), "no device key for a bad approval");
  }

  const n = harness();
  await n.link.start(TAB);
  n.setVerified(null);
  assert.deepEqual(await n.link.create(TAB), { ok: false, error: "not-verified" });
  assert.equal(n.enrolled(), null);
  n.setVerified("https://drive.other.example");
  assert.deepEqual(await n.link.create(TAB), { ok: false, error: "no-link" }, "a link stays on its origin");

  const c = harness();
  c.setEnrolled(KEY);
  await c.link.start(TAB);
  assert.deepEqual(await c.link.cancel(TAB), { ok: true });
  assert.deepEqual(c.keyOps.at(-1), { op: "kydrive-cancel", origin: ORIGIN, account: USER }, "cancel ends only the pending link");
  assert.ok(!c.keyOps.some((o) => o["op"] === "kydrive-forget"), "an account already linked here stays");
});

test("the relay takes only same-origin API requests, from the background only", () => {
  const ok = { type: RELAY_FETCH, origin: "https://drive.example.com", method: "GET", path: "/api/vault-keys/u", headers: { Authorization: "Bearer x" }, session: false };
  assert.ok(parseRelayFetch(ok));
  for (const bad of [
    { ...ok, origin: undefined },
    { ...ok, origin: "http://drive.example.com" },
    { ...ok, origin: "https://drive.example.com/x" },
    { ...ok, path: "https://evil.example/api/x" },
    { ...ok, path: "//evil.example/api/x" },
    { ...ok, path: "/api/../logout" },
    { ...ok, path: "/login" },
    { ...ok, method: "PATCH" },
    { ...ok, headers: { Cookie: "a=b" } },
    { ...ok, headers: { "X-CSRF-Token": "t" } },
    { ...ok, session: "yes" },
    Object.assign(Object.create({ evil: 1 }) as object, ok),
  ]) {
    assert.equal(parseRelayFetch(bad), null, JSON.stringify(bad));
  }
  assert.equal(parseRelayPageKey({ type: "kyverify:bg:page-vault-key", origin: "https://drive.example.com", user: "u", clear: "yes" }), null);
  assert.equal(parseRelayPageKey({ type: "kyverify:bg:page-vault-key", user: "u", clear: false }), null, "no origin");
  const url = "chrome-extension://id/background.js";
  const bg = [url];
  assert.ok(isBackgroundSender({ id: "id", url }, "id", bg));
  assert.ok(!isBackgroundSender({ id: "id", url, tab: { id: 1 } }, "id", bg), "a content script");
  assert.ok(!isBackgroundSender({ id: "id", url: "chrome-extension://id/ui/popup.html" }, "id", bg), "a UI page");
  assert.ok(!isBackgroundSender({ id: "other", url }, "id", bg), "another extension");
});

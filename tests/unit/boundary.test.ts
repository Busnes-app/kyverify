import assert from "node:assert/strict";
import test from "node:test";
import {
  extractHttpsOrigin,
  normalizeHttpsOrigin,
  originToMatchPattern,
  resolveEnrolledOrigins,
} from "../../src/config/origins.js";
import {
  authorizeVerifiedPageSender,
  DocumentVerdictStore,
  VerbRateLimiter,
} from "../../src/core/boundary.js";
import {
  parsePagePortRequest,
  validatePageWindowMessageEvent,
} from "../../src/protocol/notice-contract.js";

test("boundary rejects sub-frames, wrong origin, wrong sender.id, unverified/red docs, and navigated documentIds", () => {
  const enrolled = resolveEnrolledOrigins([], []);
  const verdicts = new DocumentVerdictStore();

  verdicts.setVerdict(
    { tabId: 7, documentId: "doc-1" },
    {
      kind: "verified",
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      version: "2026.12.1",
      channel: "stable",
      sequence: 42,
      permittedSequences: [42],
      commit: "0123456789abcdef0123456789abcdef01234567",
      officialKyRelease: true,
    },
  );

  const validSender = {
    extensionId: "ext-abc",
    senderId: "ext-abc",
    senderOrigin: "https://drive.krotri.app",
    frameId: 0,
    tabId: 7,
    documentId: "doc-1",
    requireDocumentId: true,
  };

  assert.equal(
    authorizeVerifiedPageSender({ sender: validSender, enrolledOrigins: enrolled, verdicts }).ok,
    true,
  );

  // Sub-frame MUST be refused.
  assert.equal(
    authorizeVerifiedPageSender({
      sender: { ...validSender, frameId: 2 },
      enrolledOrigins: enrolled,
      verdicts,
    }).ok,
    false,
  );

  // Wrong extension sender ID MUST be refused.
  assert.equal(
    authorizeVerifiedPageSender({
      sender: { ...validSender, senderId: "other-ext" },
      enrolledOrigins: enrolled,
      verdicts,
    }).ok,
    false,
  );

  // Non-enrolled origin MUST be refused.
  assert.equal(
    authorizeVerifiedPageSender({
      sender: { ...validSender, senderOrigin: "https://evil.example" },
      enrolledOrigins: enrolled,
      verdicts,
    }).ok,
    false,
  );

  // Missing documentId on Chrome MUST be refused.
  assert.equal(
    authorizeVerifiedPageSender({
      sender: { ...validSender, documentId: undefined },
      enrolledOrigins: enrolled,
      verdicts,
    }).ok,
    false,
  );

  // New navigation resets verdict -> old documentId and new unknown documentId are BOTH refused.
  verdicts.resetForNavigation(
    { tabId: 7, documentId: "doc-2" },
    "https://drive.krotri.app",
    "kydrive-web",
  );
  assert.equal(
    authorizeVerifiedPageSender({ sender: validSender, enrolledOrigins: enrolled, verdicts }).ok,
    false,
  );
  assert.equal(
    authorizeVerifiedPageSender({
      sender: { ...validSender, documentId: "doc-2" },
      enrolledOrigins: enrolled,
      verdicts,
    }).ok,
    false,
  );

  // Red mismatch document MUST be refused.
  verdicts.setVerdict(
    { tabId: 7, documentId: "doc-2" },
    {
      kind: "mismatch",
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      mismatchKind: "csp-violation",
      recordId: "r-1",
      reason: "blocked script",
    },
  );
  assert.equal(
    authorizeVerifiedPageSender({
      sender: { ...validSender, documentId: "doc-2" },
      enrolledOrigins: enrolled,
      verdicts,
    }).ok,
    false,
  );
});

test("window message validation rejects forged event.source, subframe, mismatched origin, and oversized/unknown payloads", () => {
  const goodHello = {
    type: "kyverify:hello",
    protocolVersion: 1,
    nonce: "abcdefghijklmnop1234",
  };

  assert.ok(
    validatePageWindowMessageEvent({
      isTopFrame: true,
      eventSourceMatchesWindow: true,
      eventOrigin: "https://drive.krotri.app",
      locationOrigin: "https://drive.krotri.app",
      data: goodHello,
    }),
  );

  // Forged event.source (e.g. iframe posting to top window)
  assert.equal(
    validatePageWindowMessageEvent({
      isTopFrame: true,
      eventSourceMatchesWindow: false,
      eventOrigin: "https://drive.krotri.app",
      locationOrigin: "https://drive.krotri.app",
      data: goodHello,
    }),
    null,
  );

  // Origin mismatch
  assert.equal(
    validatePageWindowMessageEvent({
      isTopFrame: true,
      eventSourceMatchesWindow: true,
      eventOrigin: "https://evil.example",
      locationOrigin: "https://drive.krotri.app",
      data: goodHello,
    }),
    null,
  );

  // Sub-frame execution
  assert.equal(
    validatePageWindowMessageEvent({
      isTopFrame: false,
      eventSourceMatchesWindow: true,
      eventOrigin: "https://drive.krotri.app",
      locationOrigin: "https://drive.krotri.app",
      data: goodHello,
    }),
    null,
  );

  // Port request schema: rejects unknown verbs and oversized messages
  assert.ok(parsePagePortRequest({ id: "req-1", verb: "get-status" }));
  assert.equal(parsePagePortRequest({ id: "req-1", verb: "export-key" }), null);
  assert.equal(parsePagePortRequest({ id: "a".repeat(5000), verb: "get-status" }), null);
});

test("VerbRateLimiter caps requests per (tab, verb) within window", () => {
  const limiter = new VerbRateLimiter(2, 10_000);
  assert.equal(limiter.allow(1, "get-status", 1000), true);
  assert.equal(limiter.allow(1, "get-status", 2000), true);
  assert.equal(limiter.allow(1, "get-status", 3000), false);
  // Different tab is independent.
  assert.equal(limiter.allow(2, "get-status", 3000), true);
  // After window slides, tab 1 allowed again.
  assert.equal(limiter.allow(1, "get-status", 12_000), true);
});

test("origin normalization and match-pattern builder reject wildcards, <all_urls>, and non-HTTPS", () => {
  for (const bad of [
    "<all_urls>",
    "https://*/*",
    "https://*",
    "https://*.example.com",
    "https://*.example.com/",
    "https://sub.*.example.com",
    "http://drive.example.com",
    "https://user:pass@drive.example.com",
    "https://drive.example.com/path",
  ]) {
    assert.equal(normalizeHttpsOrigin(bad), null, `normalizeHttpsOrigin must reject ${bad}`);
    assert.equal(originToMatchPattern(bad), null, `originToMatchPattern must reject ${bad}`);
  }
  assert.equal(extractHttpsOrigin("https://*.example.com/"), null);
  assert.equal(extractHttpsOrigin("https://*/index.html"), null);
  assert.equal(normalizeHttpsOrigin("https://drive.example.com"), "https://drive.example.com");
  assert.equal(
    originToMatchPattern("https://drive.example.com:8443"),
    "https://drive.example.com/*",
  );
});

test("permission-missing verdict revokes verified state and is refused by authorizeVerifiedPageSender", () => {
  const enrolled = resolveEnrolledOrigins([], []);
  const verdicts = new DocumentVerdictStore();
  verdicts.setVerdict(
    { tabId: 9, documentId: "doc-perm" },
    {
      kind: "verified",
      origin: "https://drive.krotri.app",
      app: "kydrive-web",
      version: "2026.12.1",
      channel: "stable",
      sequence: 42,
      permittedSequences: [42],
      commit: "0123456789abcdef0123456789abcdef01234567",
      officialKyRelease: true,
    },
  );

  const updated = verdicts.markPermissionMissingForOrigins(
    new Set(["https://drive.krotri.app"]),
    "host-permission-revoked",
  );
  assert.equal(updated.length, 1);
  assert.equal(updated[0]?.tabId, 9);
  assert.equal(updated[0]?.verdict.kind, "permission-missing");

  const auth = authorizeVerifiedPageSender({
    sender: {
      extensionId: "ext-abc",
      senderId: "ext-abc",
      senderOrigin: "https://drive.krotri.app",
      frameId: 0,
      tabId: 9,
      documentId: "doc-perm",
      requireDocumentId: true,
    },
    enrolledOrigins: enrolled,
    verdicts,
  });
  assert.equal(auth.ok, false);
});

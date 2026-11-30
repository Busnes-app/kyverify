import assert from "node:assert/strict";
import test from "node:test";
import { parseManagedConfig } from "../../src/core/managed-config.js";

test("parseManagedConfig parses all exact spec §5 policy keys", () => {
  const cfg = parseManagedConfig({
    origins: [
      { origin: "https://drive.corp.example", app: "kydrive-web", channel: "stable" },
      { origin: "https://mail.corp.example:8443", app: "kypost-web" },
    ],
    require_verified: true,
    require_unlock_passphrase: true,
    steward_fingerprint:
      "mldsa65+ed25519:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    report_endpoint: "https://secops.corp.example/reports",
    zentri_reports: "off",
  });

  assert.equal(cfg.warnings.length, 0);
  assert.equal(cfg.origins.length, 2);
  assert.equal(cfg.origins[0]?.origin, "https://drive.corp.example");
  assert.equal(cfg.origins[0]?.app, "kydrive-web");
  assert.equal(cfg.origins[0]?.source, "managed");
  assert.equal(cfg.origins[1]?.channel, "stable");
  assert.equal(cfg.require_verified, true);
  assert.equal(cfg.require_unlock_passphrase, true);
  assert.ok(cfg.steward_fingerprint?.startsWith("mldsa65+ed25519:"));
  assert.equal(cfg.report_endpoint, "https://secops.corp.example/reports");
  assert.equal(cfg.zentri_reports, "off");
});

test("parseManagedConfig refuses insecure endpoints, non-HTTPS origins, and cannot force zentri_reports on", () => {
  const cfg = parseManagedConfig({
    origins: [
      { origin: "http://drive.corp.example", app: "kydrive-web" },
      { origin: "https://evil.example/path", app: "kydrive-web" },
      { origin: "https://ok.example", app: "unknown-app" },
    ],
    report_endpoint: "http://insecure.corp.example/reports",
    zentri_reports: "on",
    steward_fingerprint: "not-a-valid-fp",
  });

  assert.equal(cfg.origins.length, 0);
  assert.equal(cfg.report_endpoint, null);
  assert.equal(cfg.zentri_reports, null);
  assert.equal(cfg.steward_fingerprint, null);
  assert.ok(cfg.warnings.length >= 5);
});

import { test } from "node:test";
import assert from "node:assert/strict";
import { getVerifiedNoticeCopy } from "../../src/core/copy";

// A page can draw any text, so every in-page "verified" line points at the toolbar shield.
test("the verified line points at the toolbar, and only Firefox says code", () => {
  for (const kind of ["firefox", "chrome", "edge"] as const) {
    const copy = getVerifiedNoticeCopy(kind);
    assert.match(copy, /Check the shield in your toolbar\./);
    assert.equal(copy.startsWith("Code verified"), kind === "firefox");
  }
});

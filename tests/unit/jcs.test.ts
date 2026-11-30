import assert from "node:assert/strict";
import test from "node:test";
import { canonicalizeJson } from "../../src/core/jcs.js";

test("RFC 8785 JCS sorts object properties by UTF-16 code units", () => {
  // RFC 8785 Section 3.2.3 sorting test vector:
  // "\u20ac" (0x20AC), "\r" (0x000D), "1" (0x0031), "\u0080" (0x0080),
  // "\ud83d\ude00" (0xD83D 0xDE00), "\ufb33" (0xFB33)
  const input = {
    "\u20ac": "Euro Sign",
    "\r": "Carriage Return",
    "1": "One",
    "\u0080": "Control",
    "\ud83d\ude00": "Emoji: Grinning Face",
    "\ufb33": "Hebrew Letter Dalet With Dagesh",
  };
  const out = canonicalizeJson(input);
  assert.equal(
    out,
    '{"\\r":"Carriage Return","1":"One","\u0080":"Control","\u20ac":"Euro Sign","\ud83d\ude00":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}',
  );
});

test("RFC 8785 JCS normalizes -0 and nested structures without whitespace", () => {
  const out = canonicalizeJson({
    b: [-0, 1, 1e21, null, true, false],
    a: { z: "hello", a: "world" },
  });
  assert.equal(out, '{"a":{"a":"world","z":"hello"},"b":[0,1,1e+21,null,true,false]}');
});

test("RFC 8785 JCS rejects non-finite numbers, undefined, and non-plain objects", () => {
  assert.throws(() => canonicalizeJson(Number.NaN));
  assert.throws(() => canonicalizeJson(Number.POSITIVE_INFINITY));
  assert.throws(() => canonicalizeJson({ a: undefined }));
  assert.throws(() => canonicalizeJson([undefined]));
  assert.throws(() => canonicalizeJson(new Date()));
});

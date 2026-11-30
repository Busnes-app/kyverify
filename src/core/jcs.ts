/**
 * RFC 8785 JSON Canonicalization Scheme (JCS).
 *
 * Used to produce the exact canonical UTF-8 byte sequence signed by Ky release
 * keys (spec §1) and steward statements (spec §5).
 *
 * Rules per RFC 8785:
 * - No insignificant whitespace.
 * - Object properties sorted lexicographically by UTF-16 code units.
 * - Numbers serialized per ES2015 Number.prototype.toString() (Section 3.2.2.3);
 *   NaN, Infinity, -Infinity are rejected; -0 serializes as "0".
 * - Strings serialized per RFC 8785 Section 3.2.2.2 (JSON.stringify escapes
 *   control chars, quote, backslash, and uses lowercase hex).
 */

import { utf8ToBytes } from "./bytes.js";

function compareUtf16CodeUnits(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) {
      return diff;
    }
  }
  return a.length - b.length;
}

function serializeValue(value: unknown, depth: number): string {
  if (depth > 64) {
    throw new Error("jcs: nesting depth limit exceeded");
  }

  if (value === null) {
    return "null";
  }

  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number": {
      if (!Number.isFinite(value)) {
        throw new Error("jcs: non-finite number is not valid JSON");
      }
      if (Object.is(value, -0)) {
        return "0";
      }
      return String(value);
    }
    case "string":
      return JSON.stringify(value);
    case "object": {
      if (Array.isArray(value)) {
        const items: string[] = [];
        for (let i = 0; i < value.length; i += 1) {
          const elem: unknown = value[i];
          if (elem === undefined) {
            throw new Error("jcs: undefined array element is not valid JSON");
          }
          items.push(serializeValue(elem, depth + 1));
        }
        return `[${items.join(",")}]`;
      }

      const proto = Object.getPrototypeOf(value) as unknown;
      if (proto !== Object.prototype && proto !== null) {
        throw new Error("jcs: only plain JSON objects are allowed");
      }

      const record = value as Record<string, unknown>;
      const keys = Object.keys(record).sort(compareUtf16CodeUnits);
      const entries: string[] = [];
      for (const key of keys) {
        const propVal = record[key];
        if (propVal === undefined) {
          throw new Error(`jcs: undefined property "${key}" is not valid JSON`);
        }
        entries.push(`${JSON.stringify(key)}:${serializeValue(propVal, depth + 1)}`);
      }
      return `{${entries.join(",")}}`;
    }
    default:
      throw new Error(`jcs: unsupported value type "${typeof value}"`);
  }
}

export function canonicalizeJson(value: unknown): string {
  return serializeValue(value, 0);
}

export function canonicalizeJsonBytes(value: unknown): Uint8Array {
  return utf8ToBytes(canonicalizeJson(value));
}

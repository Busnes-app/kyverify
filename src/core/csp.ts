/**
 * Strict Content-Security-Policy (CSP) parser, base-policy enforcement, and
 * header builder (spec §1, §3).
 *
 * KyVerify refuses any manifest whose CSP is looser than its base policy:
 * - default-src 'none'
 * - no 'unsafe-inline', 'unsafe-eval', or 'wasm-unsafe-eval' in script directives
 * - no host, scheme, wildcard, 'self', 'strict-dynamic', or 'unsafe-hashes' in script-src
 * - script-src contains only 'sha384-...' hashes (or 'none') matching manifest script files
 * - object-src 'none', base-uri 'none', worker-src 'none'
 * - frame-ancestors 'self' (or 'none')
 * - form-action 'self' (or 'none')
 */

import { hasControlChars, isValidSriSha384 } from "./bytes.js";

export const INTEGRITY_POLICY_HEADER_NAME = "Integrity-Policy";
export const INTEGRITY_POLICY_HEADER_VALUE = "blocked-destinations=(script)";

/**
 * Fail-closed CSP installed on an enrolled origin whenever no valid manifest is
 * available (missing, malformed, invalid signature, or below rollback floor).
 */
export const LOCKDOWN_CSP =
  "default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; worker-src 'none'; frame-ancestors 'self'; form-action 'none'";

const FORBIDDEN_ANYWHERE = new Set([
  "'unsafe-eval'",
  "'wasm-unsafe-eval'",
  "'unsafe-hashes'",
  "'strict-dynamic'",
]);

const FORBIDDEN_IN_SCRIPT = new Set([
  "'unsafe-inline'",
  "'unsafe-eval'",
  "'wasm-unsafe-eval'",
  "'unsafe-hashes'",
  "'strict-dynamic'",
  "'self'",
  "*",
]);

const DIRECTIVE_NAME_RE = /^[a-z0-9-]+$/;
const CSP_HASH_TOKEN_RE = /^'(sha384-[A-Za-z0-9+/]{64})'$/;
const SCRIPT_EXT_RE = /\.(m?js)$/i;
const ALLOWED_VALUELESS_DIRECTIVES = new Set([
  "upgrade-insecure-requests",
  "block-all-mixed-content",
  "sandbox",
]);

export type CspParseResult =
  | { readonly ok: true; readonly directives: ReadonlyMap<string, readonly string[]> }
  | { readonly ok: false; readonly reason: string };

export function parseCsp(rawCsp: string): CspParseResult {
  if (rawCsp.length === 0 || rawCsp.length > 16384) {
    return { ok: false, reason: "csp-empty-or-oversized" };
  }
  if (hasControlChars(rawCsp)) {
    return { ok: false, reason: "csp-control-characters" };
  }

  const directives = new Map<string, string[]>();
  const parts = rawCsp.split(";");

  for (const rawPart of parts) {
    const trimmed = rawPart.trim();
    if (trimmed.length === 0) {
      continue;
    }
    const tokens = trimmed.split(/\s+/);
    const nameRaw = tokens[0];
    if (nameRaw === undefined || nameRaw.length === 0) {
      return { ok: false, reason: "csp-empty-directive" };
    }
    const name = nameRaw.toLowerCase();
    if (!DIRECTIVE_NAME_RE.test(name)) {
      return { ok: false, reason: `csp-invalid-directive-name:${name}` };
    }
    if (directives.has(name)) {
      return { ok: false, reason: `csp-duplicate-directive:${name}` };
    }
    const values = tokens.slice(1);
    if (values.length === 0 && !ALLOWED_VALUELESS_DIRECTIVES.has(name)) {
      return { ok: false, reason: `csp-empty-directive-value:${name}` };
    }
    directives.set(name, values);
  }

  if (directives.size === 0) {
    return { ok: false, reason: "csp-no-directives" };
  }
  return { ok: true, directives };
}

function isExactTokens(values: readonly string[] | undefined, expected: readonly string[]): boolean {
  if (values === undefined || values.length !== expected.length) {
    return false;
  }
  for (let i = 0; i < values.length; i += 1) {
    if ((values[i] ?? "").toLowerCase() !== expected[i]) {
      return false;
    }
  }
  return true;
}

export type CspValidationResult =
  | { readonly ok: true; readonly scriptHashes: readonly string[]; readonly normalizedCsp: string }
  | { readonly ok: false; readonly reason: string };

function validateScriptSourceTokens(
  values: readonly string[],
  directiveName: string,
): { readonly ok: true; readonly hashes: readonly string[] } | { readonly ok: false; readonly reason: string } {
  if (isExactTokens(values, ["'none'"])) {
    return { ok: true, hashes: [] };
  }

  const hashes: string[] = [];
  const seen = new Set<string>();
  for (const token of values) {
    const lower = token.toLowerCase();
    if (FORBIDDEN_IN_SCRIPT.has(lower)) {
      return { ok: false, reason: `csp-forbidden-token-in-${directiveName}:${token}` };
    }
    const match = CSP_HASH_TOKEN_RE.exec(token);
    if (match === null || match[1] === undefined) {
      return { ok: false, reason: `csp-non-hash-in-${directiveName}:${token}` };
    }
    const hash = match[1];
    if (!isValidSriSha384(hash)) {
      return { ok: false, reason: `csp-invalid-hash-in-${directiveName}:${token}` };
    }
    if (!seen.has(hash)) {
      seen.add(hash);
      hashes.push(hash);
    }
  }

  if (hashes.length === 0) {
    return { ok: false, reason: `csp-empty-${directiveName}` };
  }
  return { ok: true, hashes };
}

/**
 * Validate a release manifest's CSP against KyVerify's base policy and cross-check
 * its script-src hashes against the manifest's listed files.
 */
export function validateManifestCsp(
  rawCsp: string,
  manifestFiles: Readonly<Record<string, string>>,
): CspValidationResult {
  const parsed = parseCsp(rawCsp);
  if (!parsed.ok) {
    return parsed;
  }
  const { directives } = parsed;

  // Reject dangerous tokens in ANY directive.
  for (const [name, values] of directives.entries()) {
    for (const token of values) {
      const lower = token.toLowerCase();
      if (FORBIDDEN_ANYWHERE.has(lower)) {
        return { ok: false, reason: `csp-forbidden-token:${name}:${token}` };
      }
      if (lower === "'unsafe-inline'" && (name === "default-src" || name.startsWith("script-src"))) {
        return { ok: false, reason: `csp-unsafe-inline:${name}` };
      }
    }
  }

  if (!isExactTokens(directives.get("default-src"), ["'none'"])) {
    return { ok: false, reason: "csp-default-src-must-be-none" };
  }
  if (!isExactTokens(directives.get("object-src"), ["'none'"])) {
    return { ok: false, reason: "csp-object-src-must-be-none" };
  }
  if (!isExactTokens(directives.get("base-uri"), ["'none'"])) {
    return { ok: false, reason: "csp-base-uri-must-be-none" };
  }
  if (!isExactTokens(directives.get("worker-src"), ["'none'"])) {
    return { ok: false, reason: "csp-worker-src-must-be-none" };
  }

  const childSrc = directives.get("child-src");
  if (childSrc !== undefined && !isExactTokens(childSrc, ["'none'"]) && !isExactTokens(childSrc, ["'self'"])) {
    return { ok: false, reason: "csp-child-src-too-loose" };
  }

  const frameAncestors = directives.get("frame-ancestors");
  if (
    !isExactTokens(frameAncestors, ["'self'"]) &&
    !isExactTokens(frameAncestors, ["'none'"])
  ) {
    return { ok: false, reason: "csp-frame-ancestors-must-be-self-or-none" };
  }

  const formAction = directives.get("form-action");
  if (
    formAction !== undefined &&
    !isExactTokens(formAction, ["'self'"]) &&
    !isExactTokens(formAction, ["'none'"])
  ) {
    return { ok: false, reason: "csp-form-action-must-be-self-or-none" };
  }

  const scriptSrcAttr = directives.get("script-src-attr");
  if (scriptSrcAttr !== undefined && !isExactTokens(scriptSrcAttr, ["'none'"])) {
    return { ok: false, reason: "csp-script-src-attr-must-be-none" };
  }

  const scriptSrc = directives.get("script-src");
  if (scriptSrc === undefined) {
    return { ok: false, reason: "csp-missing-script-src" };
  }
  const scriptCheck = validateScriptSourceTokens(scriptSrc, "script-src");
  if (!scriptCheck.ok) {
    return scriptCheck;
  }

  const scriptSrcElem = directives.get("script-src-elem");
  if (scriptSrcElem !== undefined) {
    const elemCheck = validateScriptSourceTokens(scriptSrcElem, "script-src-elem");
    if (!elemCheck.ok) {
      return elemCheck;
    }
    const allowedSet = new Set(scriptCheck.hashes);
    for (const h of elemCheck.hashes) {
      if (!allowedSet.has(h)) {
        return { ok: false, reason: "csp-script-src-elem-exceeds-script-src" };
      }
    }
  }

  // Every hash in script-src must correspond to an entry in manifest.files,
  // and every .js/.mjs file in manifest.files must be listed in script-src.
  const allFileHashes = new Set<string>(Object.values(manifestFiles));
  const scriptFileHashes = new Set<string>();
  for (const [path, hash] of Object.entries(manifestFiles)) {
    if (SCRIPT_EXT_RE.test(path)) {
      scriptFileHashes.add(hash);
    }
  }

  const cspHashSet = new Set(scriptCheck.hashes);
  for (const hash of scriptCheck.hashes) {
    if (!allFileHashes.has(hash)) {
      return { ok: false, reason: `csp-script-hash-not-in-manifest:${hash}` };
    }
  }
  for (const hash of scriptFileHashes) {
    if (!cspHashSet.has(hash)) {
      return { ok: false, reason: `csp-missing-manifest-script-hash:${hash}` };
    }
  }

  // Ensure form-action is explicitly bounded even if omitted by the manifest.
  const outputDirectives = new Map<string, readonly string[]>(directives);
  if (!outputDirectives.has("form-action")) {
    outputDirectives.set("form-action", ["'self'"]);
  }
  // Explicitly disallow inline event handler attributes.
  if (!outputDirectives.has("script-src-attr")) {
    outputDirectives.set("script-src-attr", ["'none'"]);
  }

  const normalizedParts: string[] = [];
  for (const [name, values] of outputDirectives.entries()) {
    normalizedParts.push(values.length > 0 ? `${name} ${values.join(" ")}` : name);
  }

  return {
    ok: true,
    scriptHashes: scriptCheck.hashes,
    normalizedCsp: normalizedParts.join("; "),
  };
}

/**
 * Build a combined enforcement CSP from one or more verified manifests accepted
 * for an enrolled origin. Unions only the verified SHA-384 script-src hashes
 * while keeping the newest release's remaining strict directives.
 */
export function buildEnforcedCsp(
  verifiedPolicies: readonly { readonly normalizedCsp: string; readonly scriptHashes: readonly string[] }[],
): string {
  if (verifiedPolicies.length === 0) {
    return LOCKDOWN_CSP;
  }
  const primary = verifiedPolicies[0];
  if (primary === undefined) {
    return LOCKDOWN_CSP;
  }
  if (verifiedPolicies.length === 1) {
    return primary.normalizedCsp;
  }

  const parsed = parseCsp(primary.normalizedCsp);
  if (!parsed.ok) {
    return LOCKDOWN_CSP;
  }

  const allHashes = new Set<string>();
  for (const p of verifiedPolicies) {
    for (const h of p.scriptHashes) {
      allHashes.add(h);
    }
  }
  const sortedHashTokens = [...allHashes].sort().map((h) => `'${h}'`);

  const out: string[] = [];
  for (const [name, values] of parsed.directives.entries()) {
    if (name === "script-src" || name === "script-src-elem") {
      out.push(`${name} ${sortedHashTokens.length > 0 ? sortedHashTokens.join(" ") : "'none'"}`);
    } else {
      out.push(values.length > 0 ? `${name} ${values.join(" ")}` : name);
    }
  }
  return out.join("; ");
}

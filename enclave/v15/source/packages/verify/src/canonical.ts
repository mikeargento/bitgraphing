// Copyright (c) 2024-2026 Argento Computing Inc. Licensed under the MIT License. See LICENSE.

/**
 * bitgraph-core canonical serialization
 *
 * Produces a deterministic, UTF-8 encoded JSON byte sequence from an
 * arbitrary JavaScript value.  The output is used as the signing input
 * for BitGraphProof signatures and must be reproduced identically by any
 * verifier regardless of platform or runtime.
 *
 * Algorithm:
 *   1. Recursively sort object keys lexicographically (Unicode code-point order)
 *   2. Serialize with JSON.stringify (no whitespace)
 *   3. Encode the resulting string as UTF-8
 *
 * Constraints satisfied:
 *   - Deterministic key ordering
 *   - No whitespace variance
 *   - Stable numeric formatting (JSON.stringify uses shortest representation)
 *   - UTF-8 output (TextEncoder default)
 *   - Rejects undefined, functions, and symbols, which have no JSON repr
 *
 * Limitations:
 *   - BigInt is not serializable via JSON.stringify; callers must convert
 *     to string before passing (consistent with the `counter` field type).
 *   - NaN and Infinity are refused (they have no JSON form).
 *   - Object prototype chains are not walked; only own enumerable keys.
 *
 * This module has zero dependencies on other bitgraph-core modules so that it
 * can be used standalone for testing and external verification tooling.
 */

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Serialize `obj` to canonical JSON and return UTF-8 encoded bytes.
 *
 * Throws if `obj` contains values that cannot survive a JSON round-trip
 * without information loss (undefined top-level, functions, symbols, BigInt).
 */
export function canonicalize(obj: unknown): Uint8Array {
  const json = canonicalizeToString(obj);
  return new TextEncoder().encode(json);
}

/**
 * Serialize `obj` to a canonical JSON string.
 * Exposed for debugging and test assertions.
 */
export function canonicalizeToString(obj: unknown): string {
  return write(obj);
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/**
 * Write `value` as canonical JSON text directly, never through an intermediate object. Rebuilding objects with
 * `out[key] = value` loses a key named "__proto__" (the assignment sets the new object's prototype instead of
 * creating a property), so such a key would vanish from the signed bytes while still showing in the file.
 */
function write(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "string":
    case "boolean":
      return JSON.stringify(value);
    case "number":
      if (!Number.isFinite(value)) {
        throw new TypeError(
          `bitgraph-core/canonical: ${String(value)} is not serializable to canonical JSON`
        );
      }
      return JSON.stringify(value);
    case "undefined":
      throw new TypeError(
        "bitgraph-core/canonical: undefined values are not serializable to canonical JSON"
      );
    case "function":
    case "symbol":
      throw new TypeError(
        `bitgraph-core/canonical: ${typeof value} values are not serializable to canonical JSON`
      );
    case "bigint":
      throw new TypeError(
        "bitgraph-core/canonical: BigInt values are not serializable to canonical JSON; " +
          "convert to string (decimal) before canonicalizing"
      );
  }

  if (Array.isArray(value)) {
    // Elements keep their order; a hole is written as null, as JSON.stringify writes it.
    const parts: string[] = [];
    for (let i = 0; i < value.length; i++) parts.push(i in value ? write(value[i]) : "null");
    return `[${parts.join(",")}]`;
  }

  // Own enumerable string keys, in key order; a key whose value is undefined is left out.
  const record = value as Record<string, unknown>;
  const parts: string[] = [];
  for (const key of Object.keys(record).sort(keyOrder)) {
    const child = record[key];
    if (typeof child === "undefined") continue;
    parts.push(`${JSON.stringify(key)}:${write(child)}`);
  }
  return `{${parts.join(",")}}`;
}

/**
 * The key order every signature so far was made under: array-index keys ("0" to "4294967294", written without
 * leading zeros) first, by number; then every other key by UTF-16 code units. This is the order the earlier object
 * rebuild produced (an object lists its array-index keys first whatever order they were added in), kept exactly so
 * that no existing signature changes. It differs from RFC 8785, which sorts every key by code units.
 */
function keyOrder(a: string, b: string): number {
  const ia = isIndexKey(a);
  const ib = isIndexKey(b);
  if (ia && ib) return Number(a) - Number(b);
  if (ia) return -1;
  if (ib) return 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

function isIndexKey(k: string): boolean {
  return /^(0|[1-9][0-9]*)$/.test(k) && Number(k) < 4294967295;
}

// ---------------------------------------------------------------------------
// Utility: constant-time Uint8Array equality
// ---------------------------------------------------------------------------

/**
 * Compare two Uint8Arrays in constant time.
 *
 * Returns true iff `a` and `b` have the same length and identical contents.
 * Resistance against timing side-channels is important when comparing
 * digests and signatures in the verifier.
 *
 * Note: JavaScript runtimes may still optimize this; a native binding would
 * provide stronger guarantees.  For v0.1 this is a reasonable best-effort.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    // biome-ignore: non-null assertion safe because lengths are equal
    diff |= (a[i] as number) ^ (b[i] as number);
  }
  return diff === 0;
}

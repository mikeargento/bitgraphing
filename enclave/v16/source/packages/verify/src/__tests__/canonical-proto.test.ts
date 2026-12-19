// Copyright (c) 2024-2026 Argento Computing Inc. Licensed under the MIT License. See LICENSE.

/**
 * A key named "__proto__" inside a signed section is part of the signed bytes. When canonicalize rebuilt objects
 * with `out[key] = value`, such a key vanished from the bytes while JSON.parse kept it in the receipt, so unsigned
 * text could sit inside `commit` or `artifact` of a receipt that still verified. Checked against the first real
 * receipt of enclave image v14 (spec/vectors/bitgraph-tot-v2-real/).
 */

import { test } from "node:test";
import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { verifyAttested } from "../attested.js";
import { canonicalizeToString } from "../canonical.js";
import type { BitGraphProof } from "../types.js";

const repo = new URL("../../../../", import.meta.url);
const raw = JSON.stringify(JSON.parse(readFileSync(new URL("spec/vectors/bitgraph-tot-v2-real/receipt.json", repo), "utf8")));
const pcr0 = [(JSON.parse(raw) as { environment: { measurement: string } }).environment.measurement];
const INJECTED = '"__proto__":{"note":"UNSIGNED: transferred to Mallory"},';
const withKeyIn = (section: string): BitGraphProof => {
  const at = `"${section}":{`;
  assert.ok(raw.includes(at));
  const r = JSON.parse(raw.replace(at, at + INJECTED)) as Record<string, Record<string, unknown>>;
  assert.ok(Object.prototype.hasOwnProperty.call(r[section], "__proto__"), "JSON.parse keeps the key as a property");
  return r as unknown as BitGraphProof;
};

test("a __proto__ key from parsed JSON is written, not dropped", () => {
  const parsed = JSON.parse('{"__proto__":{"admin":true},"user":"bob"}') as unknown;
  assert.equal(canonicalizeToString(parsed), '{"__proto__":{"admin":true},"user":"bob"}');
});

test("the real receipt verifies unchanged", async () => {
  const r = await verifyAttested({ proof: JSON.parse(raw) as BitGraphProof, pcr0 });
  assert.equal(r.valid, true, r.reason);
});

for (const section of ["commit", "artifact"]) {
  test(`a __proto__ key added inside ${section} breaks the receipt`, async () => {
    const r = await verifyAttested({ proof: withKeyIn(section), pcr0 });
    assert.equal(r.valid, false);
  });
}

// Copyright (c) 2024-2026 Argento Computing Inc. Licensed under the MIT License. See LICENSE.

/**
 * A BitGraphed file (carrier v5 and v6) around a receipt whose TOT carries a signed floor. The receipt is real: the
 * first of enclave image v14 (spec/vectors/bitgraph-tot-v2-real/), which binds spec/BITGRAPH-TOT-2.md. The carrier
 * needs no change to hold it; these tests pin what its check says about the floor, and that it says nothing stale
 * about block reads and Base writes that such a receipt never had. Every check runs offline.
 *
 *   cd packages/verify && npx tsc -p . && node --test dist/__tests__/carrier-tot.test.js
 */

import { test } from "node:test";
import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { buildBitGraphedFileV5, buildBitGraphedFileV6 } from "../carrier5.js";
import { verifyCarrier } from "../carrier-verify.js";
import { parseCarrier } from "../carrier.js";
import { verifyAttested } from "../attested.js";
import { totFloorOf } from "../tot-floor.js";
import { slotFormProblem } from "../fuse.js";
import type { BitGraphProof } from "../types.js";

const repo = new URL("../../../../", import.meta.url);
const file = new Uint8Array(readFileSync(new URL("spec/BITGRAPH-TOT-2.md", repo)));
const proof = JSON.parse(readFileSync(new URL("spec/vectors/bitgraph-tot-v2-real/receipt.json", repo), "utf8")) as Record<string, unknown>;
const FLOOR = { network: "eip155:8453", number: "66095720", hashB64: "G9xjlrSMxrcJ6qaehB3xwqagBThiViOlXCUo+Q+Lg/k=" };
const claimOf = (r: Awaited<ReturnType<typeof verifyCarrier>>, id: string) => r.claims.find((c) => c.id === id);
const withTot = (change: Record<string, unknown>) => ({ ...proof, slotAllocation: { ...(proof["slotAllocation"] as Record<string, unknown>), ...change } });

test("v5 and v6 carry a v14 receipt unchanged, and the check reports the floor signed into its TOT", async () => {
  for (const [version, bg] of [[5, buildBitGraphedFileV5(file, proof, null)], [6, buildBitGraphedFileV6(file, proof, null, null)]] as const) {
    const parsed = parseCarrier(bg);
    assert.equal(parsed.kind === "carrier" ? parsed.inner.length : null, file.length, "stripping the block gives the file back");
    const r = await verifyCarrier(bg);
    assert.equal(r.verdict, "TRUE", r.reasons.join("; "));
    assert.equal(r.version, version);
    assert.deepEqual(r.totFloor, FLOOR);
    const signed = claimOf(r, "floor.signed");
    assert.equal(signed?.result, "TRUE");
    assert.match(String(signed?.detail), /Base block 66095720 \(0x1bdc6396b4…\), signed with the TOT's random number and not looked up here/);
    assert.match(r.reading, /^BitGraph #2: these exact bytes, bound by BitGraph's published enclave image v14\. Its TOT carries a signed floor, Base block 66095720: found there with that hash, the TOT was made after that block\. This file's own SHA-256 /);
    // The floor is signed, not confirmed: no bound is stated from it.
    assert.equal(r.bounds, null);
  }
});

test("nothing stale is said of a v14 receipt: no block read is missed, and no Base write is awaited", async () => {
  const r = await verifyCarrier(buildBitGraphedFileV6(file, proof, null, null));
  assert.equal(claimOf(r, "floor.read"), undefined, "a receipt with a signed floor is not told it lacks a block read");
  const ceiling = claimOf(r, "ceiling.time");
  assert.equal(ceiling?.result, "NOT_CARRIED");
  assert.equal(ceiling?.detail, "none exists: receipts of this enclave image are written to no chain");
  assert.doesNotMatch(r.reading, /Check those blocks/);
  for (const c of r.claims) assert.doesNotMatch(c.detail, /before the Base write landed|without a Base block read/, c.id);
});

test("the bytes and the floor are both held: a changed byte or a changed floor makes the file FALSE", async () => {
  const bg = buildBitGraphedFileV5(file, proof, null);
  const flipped = bg.slice();
  flipped[100] = flipped[100]! ^ 1;
  assert.equal((await verifyCarrier(flipped)).verdict, "FALSE");
  const moved = await verifyCarrier(buildBitGraphedFileV5(file, withTot({ floor: { ...FLOOR, number: "66095721" } }), null));
  assert.equal(moved.verdict, "FALSE");
  assert.equal(moved.totFloor, undefined, "a floor is read only from a proof that verifies");
  assert.equal(claimOf(moved, "floor.signed"), undefined);
});

test("a slot/2 TOT holds exactly its fields: every check refuses an extra one, the carrier's included", async () => {
  const extra = withTot({ note: "made after block 1" });
  assert.equal(slotFormProblem(extra.slotAllocation), "a bitgraph/slot/2 slotAllocation must hold exactly its listed fields");
  assert.equal(totFloorOf(extra as unknown as BitGraphProof), null);
  const direct = await verifyAttested({ proof: extra as unknown as BitGraphProof, bytes: file });
  assert.equal(direct.valid, false);
  assert.match(String(direct.reason), /must hold exactly its listed fields/);
  const carried = await verifyCarrier(buildBitGraphedFileV5(file, extra, null));
  assert.equal(carried.verdict, "FALSE");
  assert.equal(carried.totFloor, undefined);
  // A key with no value is not a field: it is absent from the record's JSON.
  assert.equal(slotFormProblem({ ...(proof["slotAllocation"] as Record<string, unknown>), time: undefined } as Record<string, unknown>), null);
  // A missing field is refused the same way.
  const { chainId: _c, ...short } = proof["slotAllocation"] as Record<string, unknown>;
  assert.match(String(slotFormProblem(short)), /exactly its listed fields/);
  // The receipt as made is in form.
  assert.equal(slotFormProblem(proof["slotAllocation"] as Record<string, unknown>), null);
  assert.equal((await verifyAttested({ proof: proof as unknown as BitGraphProof, bytes: file })).valid, true);
});

test("a caller's own pinned image is judged by its list, so a carrier under test inputs can come out TRUE", async () => {
  const V1 = JSON.parse(readFileSync(new URL("spec/vectors/bitgraph-tot-v1.json", repo), "utf8"));
  const set = V1.sets.find((x: { name: string }) => x.name === "spent-twice");
  const t = set.testTrustInputs;
  const rootDer = new Uint8Array(Buffer.from(t.rootDerB64, "base64"));
  const bg = buildBitGraphedFileV5(new Uint8Array(Buffer.from(set.filesB64[0], "base64")), set.receipts[0], null);

  const pinned = await verifyCarrier(bg, { pins: { pcr0: t.acceptedMeasurements, rootDer } });
  assert.equal(pinned.verdict, "TRUE", pinned.reasons.join("; "));
  const pins = claimOf(pinned, "attestation.pins");
  assert.deepEqual([pins?.result, pins?.name, pins?.restsOn], ["TRUE", "The image is one the verifier accepts", "the verifier's own list"]);
  assert.doesNotMatch(pinned.reading, /BitGraph's published/);
  assert.match(pinned.reading, /an enclave image on the verifier's list/);

  // A list without it, and an empty list, never make it TRUE.
  const other = await verifyCarrier(bg, { pins: { pcr0: ["00".repeat(48)], rootDer } });
  assert.notEqual(other.verdict, "TRUE");
  assert.equal(claimOf(other, "attestation.pins")?.result, "FALSE");
  const none = await verifyCarrier(bg, { pins: { pcr0: [], rootDer } });
  assert.notEqual(none.verdict, "TRUE");
  assert.equal(claimOf(none, "attestation.pins")?.result, "UNDETERMINED");

  // With no pins, the published images are the list, and a test image is not one of them.
  const plain = await verifyCarrier(bg);
  assert.notEqual(plain.verdict, "TRUE");
  assert.equal(claimOf(plain, "attestation.pins")?.name, "The image is one BitGraph published");
});

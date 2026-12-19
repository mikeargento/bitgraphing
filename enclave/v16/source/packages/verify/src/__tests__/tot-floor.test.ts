// Copyright (c) 2024-2026 Argento Computing Inc. Licensed under the MIT License. See LICENSE.

/**
 * A TOT's public floor (bitgraph/slot/2): the record's form and signature, and the rule that looks the block up.
 *
 * The receipts are signed here with a throwaway key. The block is a real one, Base 66088566, as a node returned its
 * header: its hash can be rebuilt from its fields, so the test needs no network.
 *
 *   cd packages/verify && npx tsc -p . && node --test dist/__tests__/tot-floor.test.js
 */

import { test } from "node:test";
import { strict as assert } from "node:assert";
import { getPublicKeyAsync, signAsync } from "@noble/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import { canonicalize } from "../canonical.js";
import { verifyProofIntegrity, createVerificationContext } from "../verifier.js";
import { canonicalSlotBody, computeSlotRecordHash, slotFloorProblem, bytesToBase64 } from "../fuse.js";
import { buildSignedBody } from "../proof-hash.js";
import { totFloorOf, floorHashHex, checkFloorAgainstBlock, checkFloorOnline, FLOOR_NETWORKS } from "../tot-floor.js";
import { headerRlpFromRpc, type RpcBlockHeader } from "../ceiling.js";
import { bytesToHex, keccak256, rlpDecode, rlpEncode } from "../ceiling-evm.js";
import type { BitGraphProof, SlotAllocation, SlotFloor } from "../types.js";

/** Base block 66088566, header fields as https://mainnet.base.org returned them on 2026-12-04. */
const BLOCK: Record<string, string> = {"hash":"0xbd6130b95b52264e50e2fb1e74f0168c89191c202ae0ce15a62414c15e4d01d6","parentHash":"0xac9581aa1851c9f1368cea45ec5451a15fd3348287cdf39f383bfaf9a756167d","sha3Uncles":"0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347","miner":"0x4200000000000000000000000000000000000011","stateRoot":"0x55846798a21048527efd37d499ec491057e5a7d047e45c9ff6f5deff31c8abc3","transactionsRoot":"0x420b8c61001dd68559adec79ae5df4f76be3d1100bbd25225782d19f550249b2","receiptsRoot":"0x380c536b34ed35c580ebcc4c3266bb2755ee1ac5e4c6f5cfcec5dfe36901d7fb","logsBloom":"0x800204a80a02110800841000020800200568000c63041100420780090900340130400c000f09c048c106821020029087a040050c10003100021884020034242040000300040e810a1000041a010d808601101805308c108030500113a0041010049200002282000006254002820028000c0044284806a0008000021a000801401001000108040100808002035a000500212281c100208806544da000010002800202000090008080061000cc0011c000701c240200032408021210a0410041a30c2460060080107101100a20212940080284902010185910440200010a007024801098404704000a66040041c2400201000220180041804080220802620a0109","difficulty":"0x0","number":"0x3f06e76","gasLimit":"0x2625a00","gasUsed":"0x47aef9","timestamp":"0x6b130318","timestampMs":"0x1a2424418e0","extraData":"0x01000003e80000000500000000004c4b40","mixHash":"0xb782c05be76a203d41b7e3a6e6769f6e14d8395a823d75380b07a83f4bdcf059","nonce":"0x0000000000000000","baseFeePerGas":"0x93e206","withdrawalsRoot":"0x0628322cfb77711bb4d904ceaf62715a09971a80b87cc560436c0e729abb1b3c","blobGasUsed":"0x954d0","excessBlobGas":"0x0","parentBeaconBlockRoot":"0x2d530eab54966f8bcbd0a2f37d5f30fee307bc2942ecd8c09c8fe55e0f797aee","requestsHash":"0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"};
const BLOCK_NUMBER = "66088566";
const BLOCK_HASH_B64 = Buffer.from(BLOCK["hash"]!.slice(2), "hex").toString("base64");
const BLOCK_TIME_MS = 1796408088800;
const FLOOR: SlotFloor = { network: "eip155:8453", number: BLOCK_NUMBER, hashB64: BLOCK_HASH_B64 };

const KEY = sha256(new TextEncoder().encode("tot-floor test key"));
const b64 = (u: Uint8Array) => bytesToBase64(u);
const fill = (n: number) => b64(new Uint8Array(32).fill(n));

/** A receipt as the enclave makes one, signed with the test key: slot/2 with the floor, or slot/1 without. */
async function receipt(floor?: SlotFloor): Promise<BitGraphProof> {
  const publicKeyB64 = b64(await getPublicKeyAsync(KEY));
  const body = {
    version: floor ? "bitgraph/slot/2" : "bitgraph/slot/1",
    nonceB64: fill(7), counter: "41", epochId: fill(9), publicKeyB64, chainId: "bitgraph:main",
    ...(floor ? { floor } : {}),
  };
  const slotCanonical = canonicalize(body as unknown as Record<string, unknown>);
  const slot = { ...body, signatureB64: b64(await signAsync(slotCanonical, KEY)) } as unknown as SlotAllocation;
  const proof = {
    version: "bitgraph/1",
    artifact: { hashAlg: "sha256", digestB64: fill(3) },
    commit: { nonceB64: fill(7), counter: "42", slotCounter: "41", slotHashB64: b64(sha256(slotCanonical)), epochId: fill(9), atomic: true, chainId: "bitgraph:main" },
    signer: { publicKeyB64, signatureB64: "" },
    environment: { enforcement: "measured-tee", measurement: "ab".repeat(48), attestation: { format: "aws-nitro", reportB64: "AA==" } },
    slotAllocation: slot,
  } as unknown as BitGraphProof;
  proof.signer.signatureB64 = b64(await signAsync(canonicalize(buildSignedBody(proof)), KEY));
  return proof;
}
const integrity = (proof: BitGraphProof) => verifyProofIntegrity({ proof, trustAnchors: { requireAtomic: true }, context: createVerificationContext() });
const withSlot = (p: BitGraphProof, change: Record<string, unknown>): BitGraphProof => ({ ...p, slotAllocation: { ...p.slotAllocation!, ...change } as SlotAllocation });

test("a slot/2 TOT with its floor verifies, and the spend holds the hash of the body with the floor", async () => {
  const p = await receipt(FLOOR);
  const r = await integrity(p);
  assert.equal(r.valid, true, r.reason);
  assert.deepEqual(Object.keys(canonicalSlotBody(p.slotAllocation!)).sort(), ["chainId", "counter", "epochId", "floor", "nonceB64", "publicKeyB64", "version"]);
  assert.equal(b64(computeSlotRecordHash(p.slotAllocation!)), p.commit.slotHashB64);
  assert.deepEqual(totFloorOf(p), FLOOR);
});

test("a slot/1 TOT still verifies and carries no floor", async () => {
  const p = await receipt();
  assert.equal((await integrity(p)).valid, true);
  assert.deepEqual(Object.keys(canonicalSlotBody(p.slotAllocation!)).sort(), ["chainId", "counter", "epochId", "nonceB64", "publicKeyB64", "version"]);
  assert.equal(totFloorOf(p), null);
});

test("the floor is under the TOT's signature: any change to it breaks the receipt", async () => {
  const p = await receipt(FLOOR);
  for (const floor of [{ ...FLOOR, number: "66088567" }, { ...FLOOR, hashB64: fill(1) }, { ...FLOOR, network: "eip155:1" }]) {
    const r = await integrity(withSlot(p, { floor }));
    assert.equal(r.valid, false);
    assert.match(String(r.reason), /signature verification failed/);
  }
});

test("a floor on a slot/1 TOT is not signed, so the receipt is refused and no floor is read from it", async () => {
  const p = withSlot(await receipt(), { floor: FLOOR });
  const r = await integrity(p);
  assert.equal(r.valid, false);
  assert.match(String(r.reason), /only signed in a bitgraph\/slot\/2 record/);
  assert.equal(totFloorOf(p), null);
});

test("a slot/2 TOT must carry one floor, in form", async () => {
  const p = await receipt(FLOOR);
  const { floor: _f, ...noFloor } = p.slotAllocation as unknown as Record<string, unknown>;
  assert.match(String((await integrity({ ...p, slotAllocation: noFloor as unknown as SlotAllocation })).reason), /must carry a floor/);
  const bad: Array<[unknown, RegExp]> = [
    [null, /must carry a floor/],
    ["eip155:8453", /must carry a floor/],
    [{ ...FLOOR, extra: "x" }, /exactly network, number and hashB64/],
    [{ network: FLOOR.network, number: FLOOR.number }, /exactly network, number and hashB64/],
    [{ ...FLOOR, network: "Base" }, /CAIP-2/],
    [{ ...FLOOR, number: "066088566" }, /decimal string/],
    [{ ...FLOOR, number: 66088566 }, /decimal string/],
    [{ ...FLOOR, hashB64: b64(new Uint8Array(31)) }, /32 bytes/],
    [{ ...FLOOR, hashB64: BLOCK_HASH_B64.replace(/=$/, "") }, /32 bytes/],
  ];
  for (const [floor, why] of bad) {
    assert.match(String(slotFloorProblem({ version: "bitgraph/slot/2", floor })), why);
    const r = await integrity(withSlot(p, { floor }));
    assert.equal(r.valid, false, JSON.stringify(floor));
    assert.equal(totFloorOf(withSlot(p, { floor })), null);
  }
});

test("the chain holds the block: confirmed, with the block's time and the gap to the attestation", async () => {
  const p = await receipt(FLOOR);
  const c = checkFloorAgainstBlock({ proof: p, block: BLOCK, attestedAtMs: BLOCK_TIME_MS + 412 });
  assert.equal(c.status, "confirmed");
  assert.equal(c.hashHex, BLOCK["hash"]);
  assert.equal(c.networkName, "Base");
  assert.equal(c.blockUrl, "https://basescan.org/block/66088566");
  assert.equal(c.blockTimeMs, BLOCK_TIME_MS);
  assert.equal(c.timeBoundByHash, true, "the header rebuilds to the floor's hash, so its second is covered by it");
  assert.equal(c.gapMs, 412);
  assert.equal(c.stale, undefined, "no limit was given, so nothing is flagged");
  assert.equal(floorHashHex(FLOOR), BLOCK["hash"]);
  assert.equal(FLOOR_NETWORKS["eip155:8453"]!.name, "Base");
});

test("two clocks: a block stamped after the attestation gives a negative gap, and that is not a failure", async () => {
  const c = checkFloorAgainstBlock({ proof: await receipt(FLOOR), block: BLOCK, attestedAtMs: BLOCK_TIME_MS - 300, maxGapMs: 2000 });
  assert.equal(c.status, "confirmed");
  assert.equal(c.gapMs, -300);
  assert.equal(c.stale, false);
});

test("a stale floor is flagged when a limit is given, and stays confirmed", async () => {
  const p = await receipt(FLOOR);
  const stale = checkFloorAgainstBlock({ proof: p, block: BLOCK, attestedAtMs: BLOCK_TIME_MS + 90_000, maxGapMs: 2000 });
  assert.equal(stale.status, "confirmed");
  assert.equal(stale.gapMs, 90_000);
  assert.equal(stale.stale, true);
  assert.equal(checkFloorAgainstBlock({ proof: p, block: BLOCK, attestedAtMs: BLOCK_TIME_MS + 2000, maxGapMs: 2000 }).stale, false);
});

test("a finer time is used only inside the header's own second; without one the second stands", async () => {
  const p = await receipt(FLOOR);
  assert.equal(checkFloorAgainstBlock({ proof: p, block: { ...BLOCK, timestampMs: "0x1" } }).blockTimeMs, 1796408088000);
  const { timestampMs: _ms, ...seconds } = BLOCK;
  assert.equal(checkFloorAgainstBlock({ proof: p, block: seconds }).blockTimeMs, 1796408088000);
});

test("the chain does not hold the block: not confirmed, and it says why", async () => {
  const p = await receipt(FLOOR);
  const unknown = checkFloorAgainstBlock({ proof: p, block: null, attestedAtMs: 5 });
  assert.equal(unknown.status, "not-confirmed");
  assert.match(String(unknown.detail), /has no block 66088566/);
  const other = checkFloorAgainstBlock({ proof: p, block: { ...BLOCK, hash: "0x" + "11".repeat(32) } });
  assert.equal(other.status, "not-confirmed");
  assert.match(String(other.detail), /another hash/);
  const wrong = checkFloorAgainstBlock({ proof: p, block: { ...BLOCK, number: "0x1" } });
  assert.equal(wrong.status, "not-confirmed");
  // A floor naming a block that is not this one.
  const fake = await receipt({ ...FLOOR, hashB64: fill(5) });
  assert.equal(checkFloorAgainstBlock({ proof: fake, block: BLOCK }).status, "not-confirmed");
  assert.equal(unknown.blockTimeMs, undefined, "an unconfirmed floor reports no time");
});

test("a header whose fields do not rebuild to the hash is confirmed by the hash alone; its time is the node's word", async () => {
  const c = checkFloorAgainstBlock({ proof: await receipt(FLOOR), block: { ...BLOCK, gasUsed: "0x1" } });
  assert.equal(c.status, "confirmed");
  assert.equal(c.timeBoundByHash, false);
});

test("no floor, nothing to check", async () => {
  assert.deepEqual(checkFloorAgainstBlock({ proof: await receipt(), block: BLOCK }), { status: "none" });
  assert.deepEqual(await checkFloorOnline({ proof: await receipt(), fetcher: (async () => { throw new Error("must not be called"); }) as unknown as typeof fetch }), { status: "none" });
});

test("the online step asks for the block by number and applies the same rule", async () => {
  const p = await receipt(FLOOR);
  const asked: unknown[] = [];
  const node = (result: unknown, status = 200) => (async (_url: string, init: { body: string }) => {
    asked.push(JSON.parse(init.body));
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status });
  }) as unknown as typeof fetch;
  const ok = await checkFloorOnline({ proof: p, attestedAtMs: BLOCK_TIME_MS + 100, maxGapMs: 2000, fetcher: node(BLOCK) });
  assert.equal(ok.status, "confirmed");
  assert.equal(ok.gapMs, 100);
  assert.deepEqual((asked[0] as { method: string; params: unknown[] }).params, ["0x3f06e76", false]);
  assert.equal((await checkFloorOnline({ proof: p, fetcher: node(null) })).status, "not-confirmed");
  // A lookup that cannot be made is not a verdict on the floor.
  assert.equal((await checkFloorOnline({ proof: p, fetcher: node(null, 502) })).status, "not-checked");
  assert.equal((await checkFloorOnline({ proof: p, fetcher: (async () => { throw new Error("offline"); }) as unknown as typeof fetch })).status, "not-checked");
  const elsewhere = await checkFloorOnline({ proof: await receipt({ ...FLOOR, network: "eip155:1" }), fetcher: node(BLOCK) });
  assert.equal(elsewhere.status, "not-checked");
  assert.match(String(elsewhere.detail), /does not know the network/);
});

test("every answer says where its block came from: a lookup, or a block the caller supplied", async () => {
  const p = await receipt(FLOOR);
  const node = (result: unknown) => (async () => new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }))) as unknown as typeof fetch;
  assert.equal((await checkFloorOnline({ proof: p, fetcher: node(BLOCK) })).source, "lookup");
  assert.equal((await checkFloorOnline({ proof: p, fetcher: node(null) })).source, "lookup");
  assert.equal(checkFloorAgainstBlock({ proof: p, block: BLOCK }).source, "supplied");
  assert.equal(checkFloorAgainstBlock({ proof: p, block: null }).source, "supplied");
  assert.equal(checkFloorAgainstBlock({ proof: p, block: { ...BLOCK, hash: "0x" + "11".repeat(32) } }).source, "supplied");
  // No block was considered: nothing to name.
  assert.equal((await checkFloorOnline({ proof: p, fetcher: (async () => { throw new Error("offline"); }) as unknown as typeof fetch })).source, undefined);
  assert.equal(checkFloorAgainstBlock({ proof: await receipt(), block: BLOCK }).source, undefined);
});

test("a made-up header matches its own hash, so a supplied block is never a lookup; the chain refutes it", async () => {
  // A header nobody mined: the real one with a number Base has not reached and a time to suit. It is
  // self-consistent, so its fields rebuild to its hash exactly as a real header's do.
  const real = rlpDecode(headerRlpFromRpc(BLOCK as unknown as RpcBlockHeader, BLOCK["hash"]!)!) as Uint8Array[];
  const number = "0x3b9aca00"; // 1,000,000,000
  const timestamp = "0x77359400"; // 2033
  const be = (hex: string) => new Uint8Array(Buffer.from(hex.slice(2), "hex"));
  const forged = [...real];
  forged[8] = be(number);
  forged[11] = be(timestamp);
  const hash = bytesToHex(keccak256(rlpEncode(forged)));
  const { timestampMs: _ms, ...rest } = BLOCK;
  const madeUp = { ...rest, number, timestamp, hash };
  const p = await receipt({ network: "eip155:8453", number: "1000000000", hashB64: Buffer.from(hash.slice(2), "hex").toString("base64") });
  assert.equal((await integrity(p)).valid, true, "a floor is signed for its form, not for its block: the receipt itself is in order");

  // Handed in by the caller, it matches itself. The answer says so and claims no lookup.
  const supplied = checkFloorAgainstBlock({ proof: p, block: madeUp });
  assert.equal(supplied.status, "confirmed");
  assert.equal(supplied.timeBoundByHash, true);
  assert.equal(supplied.source, "supplied");

  // Asked of the chain, there is no such block.
  const node = (result: unknown) => (async () => new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }))) as unknown as typeof fetch;
  const looked = await checkFloorOnline({ proof: p, fetcher: node(null) });
  assert.equal(looked.status, "not-confirmed");
  assert.equal(looked.source, "lookup");
});

test("a network this checker does not know is never judged, whatever block is handed in", async () => {
  const p = await receipt({ ...FLOOR, network: "eip155:1" });
  for (const block of [null, BLOCK]) {
    const c = checkFloorAgainstBlock({ proof: p, block });
    assert.equal(c.status, "not-checked");
    assert.match(String(c.detail), /does not know the network eip155:1/);
    assert.equal(c.source, undefined);
  }
  // Naming a node does not teach the checker a network: it cannot tell which chain the node serves.
  let asked = 0;
  const node = (async () => { asked++; return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: BLOCK })); }) as unknown as typeof fetch;
  assert.equal((await checkFloorOnline({ proof: p, rpcUrl: "https://node.example", fetcher: node })).status, "not-checked");
  assert.equal(asked, 0);
});

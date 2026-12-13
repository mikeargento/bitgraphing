// Copyright (c) 2024-2026 Argento Computing Inc. Licensed under the MIT License. See LICENSE.

/**
 * The Base floor of SPEC-v2 (proofs that sign commit.slotFloor) and Base's block time.
 *
 * That format requires a floor block stamped on the two-second schedule, 1686789347 + 2n. Base kept that schedule
 * through block 53556127 and has made a block every 200 ms since. The rule is the format's own and stays; these
 * tests pin where the schedule ended and what the check says about a block made after it.
 *
 * The header is a real one, Base 66102607, as https://mainnet.base.org and https://base-rpc.publicnode.com both
 * returned it on 2026-12-04. Its hash rebuilds from its fields, so the test needs no network.
 *
 *   cd packages/verify && npx tsc -p . && node --test dist/__tests__/base-schedule.test.js
 */

import { test } from "node:test";
import { strict as assert } from "node:assert";
import {
  BASE_MAINNET_GENESIS_TIME, BASE_BLOCK_TIME_SECONDS, BASE_TWO_SECOND_SCHEDULE_LAST_BLOCK,
  checkFloorHeader, headerRlpFromRpc, onBaseSchedule, type RpcBlockHeader,
} from "../ceiling.js";
import { decodeHeader } from "../ceiling-evm.js";
import type { SignedFloor } from "../fuse.js";

const BLOCK = {"hash":"0x53a5619d57cd89bd82de045ea841a695e3340863566bb4fac60138f28ca79e42","parentHash":"0x6781b7f5bd596455020131e89557daa52c2c4b1227d03db46625c82dd6c4179c","sha3Uncles":"0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347","miner":"0x4200000000000000000000000000000000000011","stateRoot":"0x906e6e52cfa084708368f8e34c8376b11070d749cd9e77525bc0a8f2856d569b","transactionsRoot":"0xc925df26e69707d7adf33484909980a712dd129ab70626582a640e5ab545eb97","receiptsRoot":"0x950853517c9a5f02edad28e78e59fc6f91e19ccd020b6d2f23c979b1b18d9bc0","logsBloom":"0x15000480004410209009000003001ba220000000200400006504800100040000002c4011106801d21206c211001610000058080026002122c200a68028b650002400000000500408080044080020000030428000120c102000088108e240006010800000aa0a0020080000040400095091001080901400220302901200080200b8000404a100500841a0041120100b00898482688420000031080004040100000241000042801a0c016013020000a000020041020492000a60a71202400002a62000920260800061004500000020080000098040042002200a060000810060040010281001044842006002681401140280820424008000102014064000000000","difficulty":"0x0","number":"0x3f0a54f","gasLimit":"0x2625a00","gasUsed":"0x684af7","timestamp":"0x6b130e11","extraData":"0x01000003e80000000500000000004c4b40","mixHash":"0xb2af60c2aa40d4378a9a5bbaab3b81434f415f7badbd4f44606526f5666a32fb","nonce":"0x0000000000000000","baseFeePerGas":"0x7cf326","withdrawalsRoot":"0x0628322cfb77711bb4d904ceaf62715a09971a80b87cc560436c0e729abb1b3c","blobGasUsed":"0x1dcfd4","excessBlobGas":"0x0","parentBeaconBlockRoot":"0xe6460896c66e65ebb6b03ba2b478ec9de950ad08a258cd1160ac4a2c89780956","requestsHash":"0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","timestampMs":"0x1a2426ef268"} as unknown as RpcBlockHeader & { timestampMs: string };
const NUMBER = 66102607;
const SECONDS = 1796410897;

test("the real header of Base 66102607 rebuilds to its hash and decodes to its number and time", () => {
  const rlp = headerRlpFromRpc(BLOCK, BLOCK.hash);
  assert.ok(rlp, "the header rebuilds from the node's fields");
  const h = decodeHeader(rlp);
  assert.equal(h.hash, "0x53a5619d57cd89bd82de045ea841a695e3340863566bb4fac60138f28ca79e42");
  assert.equal(h.number, NUMBER);
  assert.equal(h.timestamp, SECONDS);
  assert.equal(Number(BigInt(BLOCK.timestampMs)), SECONDS * 1000, "this block falls on a whole second");
});

test("the two-second schedule holds through block 53556127 and not after", () => {
  assert.equal(BASE_BLOCK_TIME_SECONDS, 2);
  // Read from Base mainnet on 2026-12-04: 53556127 is stamped 1793901601 (on the schedule), and the next four
  // blocks carry the same second, 200 ms apart.
  assert.equal(onBaseSchedule(BASE_TWO_SECOND_SCHEDULE_LAST_BLOCK, 1793901601), true);
  assert.equal(onBaseSchedule(BASE_TWO_SECOND_SCHEDULE_LAST_BLOCK + 1, 1793901601), false);
  assert.equal(onBaseSchedule(1, 1686789349), true);
  assert.equal(onBaseSchedule(50000000, 1786789347), true);
  // Today's blocks are far off it: the schedule would put 66102607 in 2027.
  assert.equal(BASE_MAINNET_GENESIS_TIME + BASE_BLOCK_TIME_SECONDS * NUMBER, 1818994561);
  assert.equal(onBaseSchedule(NUMBER, SECONDS), false);
});

test("a SPEC-v2 floor naming a block after the schedule ended is refused, and the reason says why", () => {
  const rlp = headerRlpFromRpc(BLOCK, BLOCK.hash)!;
  const signed: SignedFloor = { chain: "base", blockNumber: NUMBER, blockHash: BLOCK.hash, blockTimestamp: SECONDS };
  const r = checkFloorHeader(signed, rlp, "base");
  assert.equal(r.ok, false);
  assert.match((r as { reason: string }).reason, /off the two-second schedule this proof format requires \(1818994561\)/);
  assert.match((r as { reason: string }).reason, /after block 53556127/);
  // The hash, number and signed time all hold; only the format's schedule rule refuses it.
  assert.equal(checkFloorHeader({ ...signed, blockTimestamp: SECONDS + 1 }, rlp, "base").ok, false);
  assert.match((checkFloorHeader({ ...signed, blockTimestamp: SECONDS + 1 }, rlp, "base") as { reason: string }).reason, /the header's time is 1796410897, the proof signs 1796410898/);
});

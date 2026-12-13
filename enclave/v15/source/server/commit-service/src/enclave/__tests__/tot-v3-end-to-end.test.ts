// Copyright (c) Argento Computing Inc. All rights reserved. See LICENSE.

/**
 * Enclave v15 end to end: the UNMODIFIED src/enclave/app.ts makes receipts, and the reference check of
 * bitgraph-tot-v3 (packages/audit, spec/BITGRAPH-TOT-3.md) accepts them.
 *
 * As in bind-failure.test.ts, the app runs as a child process from a copy with two patches: a software NSM and a
 * loopback port in place of the Unix socket. Here the software NSM answers like the hardware does: DescribePCR gives
 * the test measurement, and Attestation returns a COSE_Sign1 document in AWS Nitro's shape over exactly the user_data
 * the enclave asked for, signed by a test P-384 leaf under a test root (spec/tools/tot-v3-test-trust.mjs, the inputs
 * the v3 vectors publish). So everything the checker checks is the enclave's own work except the hardware's
 * signature and the measurement, which are the test inputs, passed to the checker explicitly.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { connect } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { sha256 } from "@noble/hashes/sha256";
import { canonicalize } from "bitgraph";
import { verifyTotReceipt, checkSpentOnce } from "@mikeargento/bitgraph-audit";

const here = dirname(fileURLToPath(import.meta.url));
const SRC = join(here, "..", "app.ts");
const BUILD = join(here, "..", "..", "..", ".build-test-v3");
const TRUST = pathToFileURL(join(here, "..", "..", "..", "..", "..", "spec", "tools", "tot-v3-test-trust.mjs")).href;
const PORT = 59600 + Math.floor(Math.random() * 300);

const b64 = (u: Uint8Array) => Buffer.from(u).toString("base64");
const digestOf = (s: string) => b64(sha256(new TextEncoder().encode(s)));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function patchedApp(): string {
  let code = readFileSync(SRC, "utf8");
  const patch = (anchor: string, replacement: string, label: string) => {
    const n = code.split(anchor).length - 1;
    if (n !== 1) throw new Error(`test harness: anchor for ${label} found ${n} times; app.ts changed, refresh the harness`);
    code = code.replace(anchor, replacement);
  };
  patch(
    "const nsmClient = new DefaultNsmClient();",
    `// TEST HARNESS ONLY: a software NSM that attests like the hardware, under the published test trust inputs.
import { randomBytes as __tRandom } from "node:crypto";
import { testTrust as __testTrust } from ${JSON.stringify(TRUST)};
const __trust = __testTrust();
const nsmClient = {
  async request(req: Record<string, unknown>): Promise<Record<string, unknown>> {
    if ("DescribePCR" in req) return { DescribePCR: { lock: true, data: new Uint8Array(__trust.TEST_PCR0) } };
    if ("GetRandom" in req) return { GetRandom: { random: new Uint8Array(__tRandom(256)) } };
    if ("Attestation" in req) {
      const ud = (req["Attestation"] as { user_data?: Uint8Array }).user_data ?? new Uint8Array();
      return { Attestation: { document: new Uint8Array(Buffer.from(__trust.attestation(new Uint8Array(ud), Date.now()), "base64")) } };
    }
    throw new Error("test NSM: unsupported request " + JSON.stringify(Object.keys(req)));
  },
};`,
    "nsm client",
  );
  patch(
    'server.listen(SOCKET_PATH, () => {\n  console.log(`[enclave] listening on ${SOCKET_PATH}`);\n});',
    `server.listen(${PORT}, "127.0.0.1", () => { console.log("[enclave] TEST HARNESS listening on 127.0.0.1:${PORT} (instead of " + SOCKET_PATH + ")"); });`,
    "listen",
  );
  return code;
}

function ask(req: Record<string, unknown>): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const sock = connect(PORT, "127.0.0.1");
    let out = "";
    sock.on("connect", () => sock.end(JSON.stringify(req)));
    sock.on("data", (c) => { out += c.toString("utf8"); });
    sock.on("end", () => { try { resolve(JSON.parse(out)); } catch (e) { reject(e); } });
    sock.on("error", reject);
  });
}

let child: ChildProcess;
let output = "";
let trust: { rootDer: Uint8Array; TEST_MEASUREMENT: string };

before(async () => {
  trust = (await import(TRUST)).testTrust();
  mkdirSync(BUILD, { recursive: true });
  writeFileSync(join(BUILD, "app.test.ts"), patchedApp());
  child = spawn(process.execPath, ["--import", "tsx/esm", join(BUILD, "app.test.ts")], { stdio: ["ignore", "pipe", "pipe"] });
  child.stdout!.on("data", (c) => { output += c.toString(); });
  child.stderr!.on("data", (c) => { output += c.toString(); });
  for (let i = 0; i < 200; i++) {
    if (output.includes("TEST HARNESS listening")) { await ask({ action: "init" }); return; }
    if (child.exitCode !== null) throw new Error("enclave exited:\n" + output);
    await sleep(100);
  }
  throw new Error("enclave did not start:\n" + output);
});
after(() => { child?.kill("SIGTERM"); rmSync(BUILD, { recursive: true, force: true }); });

test("receipts the v15 enclave makes are accepted by the bitgraph-tot-v3 reference check", async () => {
  const inputs = { rootDer: trust.rootDer, measurements: [trust.TEST_MEASUREMENT] };
  const made: unknown[] = [];
  for (const text of ["first file", "second file", "third file"]) {
    const reply = await ask({ action: "bind", digestB64: digestOf(text) });
    const receipt = reply["proof"] as Record<string, Record<string, unknown>>;
    assert.ok(receipt, `a receipt came back: ${JSON.stringify(reply).slice(0, 200)}`);
    const r = await verifyTotReceipt({ receipt, file: new TextEncoder().encode(text), ...inputs });
    assert.equal(r.verdict, "ACCEPT", `${text}: ${r.reason ?? ""}`);
    assert.equal(r.file, "compared");
    assert.ok(r.checks.find((c) => c.name === "Bound to this proof" && c.pass && /ML-DSA-87/.test(c.detail)), `${text}: user_data binds the body and the ML-DSA-87 key`);
    // The same receipt with the wrong file, or without ML-DSA-87, is refused.
    assert.equal((await verifyTotReceipt({ receipt, file: new TextEncoder().encode(text + "!"), ...inputs })).verdict, "REJECT");
    const stripped = structuredClone(receipt);
    delete stripped["signer"]!["mldsaSignatureB64"];
    assert.equal((await verifyTotReceipt({ receipt: stripped, ...inputs })).verdict, "REJECT");
    made.push(receipt);
  }
  // One line: each receipt chains to the one before it, and no TOT is consumed twice.
  const chain = (p: unknown) => b64(sha256(canonicalize(p as Record<string, unknown>)));
  assert.equal((made[1] as Record<string, Record<string, unknown>>)["commit"]!["prevB64"], chain(made[0]));
  assert.equal((made[2] as Record<string, Record<string, unknown>>)["commit"]!["prevB64"], chain(made[1]));
  assert.equal((await checkSpentOnce(made)).verdict, "ACCEPT");
  // And the real trust inputs refuse them: the test root is not AWS's and the test measurement is no published image.
  assert.equal((await verifyTotReceipt({ receipt: made[0] })).verdict, "REJECT");
});

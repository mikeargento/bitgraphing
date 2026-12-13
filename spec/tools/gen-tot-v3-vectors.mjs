// Generate the bitgraph-tot-v3 test vectors: spec/vectors/bitgraph-tot-v3.json.
//
//   node spec/tools/gen-tot-v3-vectors.mjs     (from the repository root, after building packages/verify and packages/audit)
//
// bitgraph-tot-v3 is bitgraph-tot-v1 with a second signature: ML-DSA-87 (FIPS 204, pure, empty context) signs exactly
// the canonical bytes Ed25519 signs, on both records, the TOT (record version bitgraph/slot/3) and the signed body. Both records name the ML-DSA-87 key's SHA-256 (mldsaKeyHashB64), the receipt carries the key
// (signer.mldsaPublicKeyB64), and the attestation's user_data is the signed body's SHA-256 followed by the key's.
//
// Every receipt here is made under published TEST trust inputs (seeds below): a test Ed25519 key, a test ML-DSA-87
// key, a test P-384 root and leaf certificate, a test measurement and a test attestation document. They are not AWS's
// or BitGraph's, they are not BitGraphs, and a checker accepts them only when the test inputs are passed in. No
// BitGraph was made for them.
//
// Everything is deterministic (Ed25519, RFC 6979 ECDSA, and ML-DSA-87 signed with no added randomness, FIPS 204's
// deterministic variant), so the output is byte-identical on every run. The enclave signs ML-DSA-87 hedged, with
// fresh randomness; a hedged signature verifies exactly as a deterministic one does.

import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha512";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { TEST, testTrust } from "./tot-v3-test-trust.mjs";
import * as v from "../../packages/verify/dist/index.js";
import { verifyTotReceipt, checkSpentOnce, TOT_FORMAT_V3, TOT_V3_MEASUREMENTS } from "../../packages/audit/dist/index.js";

ed.etc.sha512Sync = (...m) => sha512(ed.etc.concatBytes(...m));

const root = new URL("../../", import.meta.url);
const sha256 = (b) => new Uint8Array(createHash("sha256").update(b).digest());
const b64 = (b) => Buffer.from(b).toString("base64");
const utf8 = (s) => new TextEncoder().encode(s);
const clone = (o) => JSON.parse(JSON.stringify(o));

// ---- Test trust inputs: a P-384 root and leaf, a measurement and attestation documents (tot-v3-test-trust.mjs).
const { rootDer, TEST_MEASUREMENT, attestation } = testTrust();

// ---- The epoch's two keys, as the v15 enclave holds them, under the test inputs.
const priv = sha256(utf8(TEST.ed25519Seed));
const publicKeyB64 = b64(await ed.getPublicKeyAsync(priv));
const pq = ml_dsa87.keygen(sha256(utf8(TEST.mldsaSeed)));
const otherPq = ml_dsa87.keygen(sha256(utf8(TEST.otherMldsaSeed)));
const mldsaPublicKeyB64 = b64(pq.publicKey);
const keyHash = (pk) => b64(sha256(pk));
const EPOCH = b64(sha256(utf8("bitgraph-tot-v3 vector epoch")));
/** ML-DSA-87, pure, empty context, deterministic (no added randomness). */
const pqSign = (msg, sk) => ml_dsa87.sign(msg, sk, { extraEntropy: false });
/** One byte of a base64 value flipped, so it still decodes to the same length and no longer verifies. */
const flip = (s) => { const b = Buffer.from(s, "base64"); b[b.length >> 1] ^= 0x01; return b.toString("base64"); };

/**
 * One receipt as the v15 enclave makes it: a bitgraph/slot/3 TOT at count `n` (with `floor` signed into it only for
 * the vector that tests a floor's refusal), consumed at n+1 on the SHA-256 of `text`, both records signed by Ed25519
 * and ML-DSA-87, attested at `attestedAtMs` with
 * user_data = SHA-256(signed body) || SHA-256(ML-DSA-87 key). The options make the refused vectors: `totKeyHash`
 * signs another key's hash into the TOT, `userData` replaces what the attestation carries, `mutate` changes the
 * finished receipt.
 */
async function make({ n, text, floor, attestedAtMs, nonceText, totKeyHash, userData, mutate }) {
  const totBody = {
    version: "bitgraph/slot/3",
    nonceB64: b64(sha256(utf8(nonceText ?? `bitgraph-tot-v3 vector random value ${n}`))),
    counter: String(n),
    epochId: EPOCH,
    publicKeyB64,
    mldsaKeyHashB64: totKeyHash ?? keyHash(pq.publicKey),
    chainId: "bitgraph:main",
    ...(floor ? { floor } : {}),
  };
  const totCanonical = v.canonicalize(totBody);
  const tot = { ...totBody, signatureB64: b64(await ed.signAsync(totCanonical, priv)), mldsaSignatureB64: b64(pqSign(totCanonical, pq.secretKey)) };
  const artifact = { hashAlg: "sha256", digestB64: b64(sha256(utf8(text))) };
  const commit = { nonceB64: tot.nonceB64, counter: String(n + 1), slotCounter: tot.counter, slotHashB64: b64(sha256(totCanonical)), epochId: EPOCH, atomic: true, chainId: "bitgraph:main" };
  const signedBody = { version: "bitgraph/1", artifact, commit, publicKeyB64, enforcement: "measured-tee", measurement: TEST_MEASUREMENT, attestationFormat: "aws-nitro", mldsaKeyHashB64: keyHash(pq.publicKey) };
  const bodyCanonical = v.canonicalize(signedBody);
  let receipt = {
    version: "bitgraph/1",
    artifact,
    commit,
    signer: { publicKeyB64, signatureB64: b64(await ed.signAsync(bodyCanonical, priv)), mldsaPublicKeyB64, mldsaSignatureB64: b64(pqSign(bodyCanonical, pq.secretKey)) },
    environment: { enforcement: "measured-tee", measurement: TEST_MEASUREMENT, attestation: { format: "aws-nitro", reportB64: "" } },
    slotAllocation: tot,
  };
  const ud = userData ?? Uint8Array.from([...sha256(bodyCanonical), ...sha256(pq.publicKey)]);
  receipt.environment.attestation.reportB64 = attestation(ud, attestedAtMs);
  if (mutate) receipt = await mutate(clone(receipt), { totCanonical, bodyCanonical });
  return { receipt, file: utf8(text) };
}

const AT = Date.UTC(2026, 11, 13, 12, 0, 0); // a fixed attestation time, so the file regenerates byte for byte
const valid = await make({ n: 50, text: "a file, bound under a TOT signed by both keys", attestedAtMs: AT });
const withFloor = await make({ n: 52, text: "a floor signed into a bitgraph/slot/3 TOT", floor: { network: "test:block", number: "1", hashB64: b64(sha256(utf8("a block"))) }, attestedAtMs: AT });
const pqTotBad = await make({ n: 54, text: "its TOT's ML-DSA-87 signature was changed", attestedAtMs: AT, mutate: (r) => { r.slotAllocation.mldsaSignatureB64 = flip(r.slotAllocation.mldsaSignatureB64); return r; } });
const pqBodyBad = await make({ n: 56, text: "its receipt's ML-DSA-87 signature was changed", attestedAtMs: AT, mutate: (r) => { r.signer.mldsaSignatureB64 = flip(r.signer.mldsaSignatureB64); return r; } });
const edTotBad = await make({ n: 58, text: "its TOT's Ed25519 signature was changed", attestedAtMs: AT, mutate: (r) => { r.slotAllocation.signatureB64 = flip(r.slotAllocation.signatureB64); return r; } });
const stripped = await make({ n: 60, text: "its ML-DSA-87 fields were taken out", attestedAtMs: AT, mutate: (r) => { delete r.signer.mldsaPublicKeyB64; delete r.signer.mldsaSignatureB64; delete r.slotAllocation.mldsaSignatureB64; return r; } });
const ud32 = await make({ n: 62, text: "its attestation carries the signed body's hash alone", attestedAtMs: AT, userData: null, mutate: async (r, { bodyCanonical }) => { r.environment.attestation.reportB64 = attestation(sha256(bodyCanonical), AT); return r; } });
const udOther = await make({ n: 64, text: "its attestation names another ML-DSA-87 key", attestedAtMs: AT, mutate: async (r, { bodyCanonical }) => { r.environment.attestation.reportB64 = attestation(Uint8Array.from([...sha256(bodyCanonical), ...sha256(otherPq.publicKey)]), AT); return r; } });
const swapped = await make({ n: 66, text: "another ML-DSA-87 key put in, its two signatures made again with it", attestedAtMs: AT, mutate: (r, { totCanonical, bodyCanonical }) => {
  r.signer.mldsaPublicKeyB64 = b64(otherPq.publicKey);
  r.signer.mldsaSignatureB64 = b64(pqSign(bodyCanonical, otherPq.secretKey));
  r.slotAllocation.mldsaSignatureB64 = b64(pqSign(totCanonical, otherPq.secretKey));
  return r;
} });
const hashMismatch = await make({ n: 68, text: "its TOT names another ML-DSA-87 key than its signed body", attestedAtMs: AT, totKeyHash: keyHash(otherPq.publicKey) });
const extraField = await make({ n: 70, text: "a bitgraph/slot/3 TOT with a field beside its own", attestedAtMs: AT, mutate: (r) => { r.slotAllocation.note = "unsigned"; return r; } });
// One TOT, consumed twice: the same random value at count 72, bound to two digests. Each is a whole receipt.
const twiceA = await make({ n: 72, text: "the first file this TOT was consumed on", attestedAtMs: AT, nonceText: "bitgraph-tot-v3 vector random value consumed twice" });
const twiceB = await make({ n: 72, text: "the second file this TOT was consumed on", attestedAtMs: AT + 1000, nonceText: "bitgraph-tot-v3 vector random value consumed twice" });

const testInputs = { rootDer, measurements: [TEST_MEASUREMENT] };

// ---- Expected results, computed by the reference check, so the file cannot drift from it.
const one = async (receipt, file, inputs) => {
  const r = await verifyTotReceipt({ receipt, ...(file ? { file } : {}), ...(inputs ?? {}) });
  return { verdict: r.verdict, ...(r.reason ? { reason: r.reason } : {}), ...(r.attestedAt ? { attestedAt: r.attestedAt } : {}) };
};
const entry = async (name, description, made, refusedBy) => {
  const expected = await one(made.receipt, made.file, testInputs);
  return {
    name, description,
    receipt: made.receipt,
    fileB64: b64(made.file),
    expected,
    expectedWithRealInputs: (await one(made.receipt, made.file)).verdict,
    refusedBy,
  };
};

const vectors = {
  format: TOT_FORMAT_V3,
  spec: "spec/BITGRAPH-TOT-3.md",
  inputs: {
    awsNitroRootSha256: "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b",
    acceptedMeasurements: TOT_V3_MEASUREMENTS,
  },
  note: "Every receipt here is made under the test trust inputs below and is checked with them passed in; with the real inputs (the AWS root and the published measurements) each is refused, which expectedWithRealInputs records. Expected verdicts come from the reference check (packages/audit/src/tot.ts). ML-DSA-87 signatures here are FIPS 204's deterministic variant (no added randomness), so the file regenerates byte for byte; a checker verifies them as any ML-DSA-87 signature.",
  testTrustInputs: {
    note: "For these vectors only. A checker MUST NOT accept these by default; they are passed in explicitly.",
    rootDerB64: b64(rootDer),
    rootSha256: Buffer.from(sha256(rootDer)).toString("hex"),
    rootKeySeed: `SHA-384 of the UTF-8 text "${TEST.rootSeed}", as a P-384 secret key`,
    leafKeySeed: `SHA-384 of the UTF-8 text "${TEST.leafSeed}", as a P-384 secret key`,
    acceptedMeasurements: [TEST_MEASUREMENT],
    measurementSeed: `SHA-384 of the UTF-8 text "${TEST.measurementSeed}"`,
    receiptKeySeed: `SHA-256 of the UTF-8 text "${TEST.ed25519Seed}", as an Ed25519 secret key`,
    receiptPublicKeyB64: publicKeyB64,
    mldsaKeySeed: `SHA-256 of the UTF-8 text "${TEST.mldsaSeed}", as the 32-byte seed of ML-DSA-87 KeyGen (FIPS 204, ML-DSA.KeyGen_internal)`,
    mldsaPublicKeySha256B64: keyHash(pq.publicKey),
    otherMldsaKeySeed: `SHA-256 of the UTF-8 text "${TEST.otherMldsaSeed}", the same way: the key the refused vectors put in its place`,
    otherMldsaPublicKeySha256B64: keyHash(otherPq.publicKey),
  },
  receipts: [
    await entry("valid", "A bitgraph/slot/3 TOT, both records signed by Ed25519 and ML-DSA-87, user_data binding the signed body and the ML-DSA-87 key.", valid, []),
    await entry("floor-on-slot-3", "A floor signed into a bitgraph/slot/3 TOT by both keys: this version's TOT carries none.", withFloor, ["R1 form"]),
    await entry("mldsa-tot-signature-bad", "The TOT's ML-DSA-87 signature changed by one bit; its Ed25519 signature still holds.", pqTotBad, ["R3 TOT signatures"]),
    await entry("mldsa-body-signature-bad", "The receipt's ML-DSA-87 signature changed by one bit; its Ed25519 signature still holds.", pqBodyBad, ["R6 receipt signatures"]),
    await entry("ed25519-tot-signature-bad", "The TOT's Ed25519 signature changed by one bit; its ML-DSA-87 signature still holds. Either signature failing refuses.", edTotBad, ["R3 TOT signatures"]),
    await entry("mldsa-stripped", "Every ML-DSA-87 field taken out, leaving a slot/3 receipt signed by Ed25519 alone.", stripped, ["R1 form"]),
    await entry("user-data-32", "The attestation's user_data is the signed body's hash alone, as before this version.", ud32, ["R8 attestation binding"]),
    await entry("user-data-other-key", "The attestation's user_data names another ML-DSA-87 key.", udOther, ["R8 attestation binding"]),
    await entry("key-swapped", "Another ML-DSA-87 key put in the receipt, both ML-DSA-87 signatures made again with it.", swapped, ["R4 TOT bound to the consumption", "R6 receipt signatures", "R8 attestation binding"]),
    await entry("key-hash-mismatch", "A TOT that names another ML-DSA-87 key than its signed body does, both records signed over exactly that.", hashMismatch, ["R4 TOT bound to the consumption"]),
    await entry("extra-field", "A bitgraph/slot/3 TOT with an unsigned field beside its own.", extraField, ["R1 form"]),
  ],
  spentTwice: [
    await entry("consumed-twice-a", "One TOT consumed on a first file.", twiceA, []),
    await entry("consumed-twice-b", "The same TOT consumed on a second file.", twiceB, []),
  ],
};

const set = await checkSpentOnce(vectors.spentTwice.map((r) => r.receipt));
vectors.spentTwiceExpected = { verdict: set.verdict, ...(set.reason ? { reason: set.reason } : {}) };

writeFileSync(new URL("spec/vectors/bitgraph-tot-v3.json", root), JSON.stringify(vectors, null, 1) + "\n");
console.log("wrote spec/vectors/bitgraph-tot-v3.json");
for (const x of [...vectors.receipts, ...vectors.spentTwice]) console.log(x.name.padEnd(26), x.expected.verdict, x.expected.reason ?? "", "| real inputs:", x.expectedWithRealInputs);
console.log("spent twice:", JSON.stringify(vectors.spentTwiceExpected));

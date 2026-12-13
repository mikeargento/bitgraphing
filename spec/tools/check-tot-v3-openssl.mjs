// Cross-check the ML-DSA-87 side of spec/vectors/bitgraph-tot-v3.json with OpenSSL (3.5 or later), a second,
// independent ML-DSA implementation.
//
//   node spec/tools/check-tot-v3-openssl.mjs [path to openssl]     (from the repository root, after building packages/verify)
//
// Three checks, none of which uses the library the vectors were made with:
//   1. OpenSSL derives the test ML-DSA-87 keys from their published seeds, and each public key matches the vectors'.
//   2. OpenSSL signs each record deterministically (FIPS 204's deterministic variant, empty context), and its
//      signature equals the vector's byte for byte, for every receipt whose ML-DSA-87 signatures were not altered.
//   3. OpenSSL verifies every ML-DSA-87 signature in the file against the canonical bytes rebuilt here, and its answer
//      matches the vector: valid where the vector's signature is untouched, invalid where it was changed.
// Exits non-zero on any disagreement.

import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as v from "../../packages/verify/dist/index.js";

const OPENSSL = process.argv[2] ?? "openssl";
const root = new URL("../../", import.meta.url);
const file = JSON.parse(readFileSync(new URL("spec/vectors/bitgraph-tot-v3.json", root), "utf8"));
const dir = mkdtempSync(join(tmpdir(), "tot-v3-openssl-"));
const sha256 = (b) => createHash("sha256").update(b).digest();
const run = (args, input) => execFileSync(OPENSSL, args, { input, stdio: ["pipe", "pipe", "pipe"] });
let failures = 0;
const fail = (msg) => { failures++; console.log("FAIL", msg); };

/** The seed text inside a `SHA-256 of the UTF-8 text "..."` description. */
const seedOf = (description) => sha256(Buffer.from(/"(.*)"/.exec(description)[1], "utf8"));

/** An ML-DSA-87 key from its 32-byte seed, as OpenSSL makes it: the private key's path, and the raw public key. */
function opensslKey(name, seed) {
  const pem = join(dir, `${name}.pem`);
  run(["genpkey", "-algorithm", "ML-DSA-87", "-pkeyopt", `hexseed:${seed.toString("hex")}`, "-out", pem]);
  const spki = run(["pkey", "-in", pem, "-pubout", "-outform", "DER"]);
  return { pem, publicKey: spki.subarray(spki.length - 2592) };
}

// 1. The keys.
const t = file.testTrustInputs;
const key = opensslKey("key", seedOf(t.mldsaKeySeed));
const other = opensslKey("other", seedOf(t.otherMldsaKeySeed));
if (sha256(key.publicKey).toString("base64") !== t.mldsaPublicKeySha256B64) fail("the ML-DSA-87 key OpenSSL derives from the published seed is not the vectors' key");
if (sha256(other.publicKey).toString("base64") !== t.otherMldsaPublicKeySha256B64) fail("the other ML-DSA-87 key OpenSSL derives from its seed is not the vectors' other key");
const keys = new Map([[key.publicKey.toString("base64"), key], [other.publicKey.toString("base64"), other]]);

/** OpenSSL's verdict on one ML-DSA-87 signature (pure, empty context) over `message` with the raw key `publicKey`. */
function opensslVerifies(publicKey, message, signature) {
  const spki = run(["pkey", "-in", keys.get(publicKey.toString("base64")).pem, "-pubout", "-outform", "DER"]);
  writeFileSync(join(dir, "pub.der"), spki);
  writeFileSync(join(dir, "msg.bin"), message);
  writeFileSync(join(dir, "sig.bin"), signature);
  try {
    run(["pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", join(dir, "pub.der"), "-in", join(dir, "msg.bin"), "-sigfile", join(dir, "sig.bin")]);
    return true;
  } catch {
    return false;
  }
}

/** OpenSSL's deterministic ML-DSA-87 signature over `message`. */
function opensslSigns(pem, message) {
  writeFileSync(join(dir, "msg.bin"), message);
  return run(["pkeyutl", "-sign", "-rawin", "-inkey", pem, "-pkeyopt", "deterministic:1", "-in", join(dir, "msg.bin")]);
}

// The records whose ML-DSA-87 signature must not verify against the bytes rebuilt from the receipt: two were changed
// after signing, key-swapped's body names the new key's hash while its signature was made over the old one's, and
// floor-on-slot-3's TOT was signed with a floor that a bitgraph/slot/3 record never holds.
const ALTERED = { "mldsa-tot-signature-bad": "tot", "mldsa-body-signature-bad": "body", "key-swapped": "body", "floor-on-slot-3": "tot" };

let checked = 0;
for (const entry of [...file.receipts, ...file.spentTwice]) {
  const r = entry.receipt;
  if (r.signer.mldsaPublicKeyB64 === undefined) continue; // mldsa-stripped: nothing ML-DSA left to check
  const pk = Buffer.from(r.signer.mldsaPublicKeyB64, "base64");
  if (!keys.has(pk.toString("base64"))) { fail(`${entry.name}: an ML-DSA-87 key that is neither test key`); continue; }
  // Each record rebuilt from the receipt as a checker rebuilds it: the TOT from its signed fields only (an extra field
  // beside them is refused by the form rule, not by the signature), the signed body with the hash of the key the
  // receipt carries.
  const records = {
    tot: { message: v.canonicalize(v.canonicalSlotBody(r.slotAllocation)), sig: Buffer.from(r.slotAllocation.mldsaSignatureB64, "base64") },
    body: { message: v.canonicalize(v.buildSignedBody(r)), sig: Buffer.from(r.signer.mldsaSignatureB64, "base64") },
  };
  for (const [which, { message, sig }] of Object.entries(records)) {
    const expected = ALTERED[entry.name] !== which;
    const got = opensslVerifies(pk, message, sig);
    checked++;
    if (got !== expected) fail(`${entry.name} ${which}: OpenSSL says ${got ? "valid" : "invalid"}, the vector says ${expected ? "valid" : "invalid"}`);
    if (expected && !opensslSigns(keys.get(pk.toString("base64")).pem, message).equals(sig)) fail(`${entry.name} ${which}: OpenSSL's deterministic signature differs from the vector's`);
  }
}
rmSync(dir, { recursive: true, force: true });
console.log(`${checked} ML-DSA-87 signatures checked with ${run(["version"]).toString().trim()}; both test keys derived from their seeds`);
if (failures > 0) { console.log(`${failures} disagreement(s)`); process.exit(1); }
console.log("OpenSSL agrees with every ML-DSA-87 key and signature in the vectors");

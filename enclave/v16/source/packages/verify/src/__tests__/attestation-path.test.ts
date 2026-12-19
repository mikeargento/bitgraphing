/**
 * The certificate path rules (nitro.ts pathProblem), a published image's retirement window under a caller's own
 * PCR0 list (attested.ts), and tree index walking past 2^31 (tree-member.ts, fuse-merkle.ts).
 *
 * Synthetic chains are built here with a P-384 root of the test's own and passed as rootDer, the way a verifier that
 * pins its own root does. The real receipts are the fixtures beside this file.
 *
 *   cd packages/verify && npx tsc -p . && node --test dist/__tests__/attestation-path.test.js
 */

import { test } from "node:test";
import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { p384 } from "@noble/curves/nist.js";
import { sha256, sha384 } from "@noble/hashes/sha2.js";
import {
  verifyNitroAttestation,
  decodeNitroAttestation,
  nitroCertificatePathProblem,
  rawEcdsaSigToDer,
  encodeSigStructure,
} from "../nitro.js";
import { verifyAttested } from "../attested.js";
import { computeAttestationUserDataB64 } from "../proof-hash.js";
import { PUBLISHED_ENCLAVE_MEASUREMENTS, imageRetiredAfterMs } from "../measurements.js";
import { treeRootFromPath } from "../tree-member.js";
import { merkleRootFromPath, merkleNodeHash } from "../fuse-merkle.js";
import type { BitGraphProof } from "../types.js";

/* ── DER and CBOR, test side only ──────────────────────────────────────── */

const cat = (...p: Uint8Array[]): Uint8Array => {
  const o = new Uint8Array(p.reduce((a, x) => a + x.length, 0));
  let i = 0;
  for (const x of p) { o.set(x, i); i += x.length; }
  return o;
};
const derLen = (n: number): Uint8Array => {
  if (n < 128) return new Uint8Array([n]);
  const b: number[] = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) b.unshift(v % 256);
  return new Uint8Array([0x80 | b.length, ...b]);
};
const der = (tag: number, ...content: Uint8Array[]): Uint8Array => { const c = cat(...content); return cat(new Uint8Array([tag]), derLen(c.length), c); };
const seq = (...p: Uint8Array[]) => der(0x30, ...p);
const oid = (...b: number[]) => der(0x06, new Uint8Array(b));
const utf8 = (s: string) => new TextEncoder().encode(s);
const ECDSA_SHA384 = oid(0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03);
const EC_PUBLIC_KEY = oid(0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01);
const SECP384R1 = oid(0x2b, 0x81, 0x04, 0x00, 0x22);
const name = (cn: string) => seq(der(0x31, seq(oid(0x55, 0x04, 0x03), der(0x0c, utf8(cn)))));
const ext = (id: number[], value: Uint8Array) => seq(oid(...id), der(0x01, new Uint8Array([0xff])), der(0x04, value));
const basicConstraints = (ca: boolean, pathLen?: number) =>
  ext([0x55, 0x1d, 0x13], seq(...(ca ? [der(0x01, new Uint8Array([0xff]))] : []), ...(pathLen !== undefined ? [der(0x02, new Uint8Array([pathLen]))] : [])));
/** keyUsage from its first byte, most significant bit = digitalSignature; 0x06 = keyCertSign and cRLSign. */
const keyUsage = (firstByte: number) => {
  let unused = 0;
  while (unused < 7 && ((firstByte >> unused) & 1) === 0) unused++;
  return ext([0x55, 0x1d, 0x0f], der(0x03, new Uint8Array([unused, firstByte])));
};
const KU_CA = 0x06;
const KU_LEAF = 0x80;

interface Key { secret: Uint8Array; publicKey: Uint8Array }
const newKey = (): Key => { const secret = p384.utils.randomSecretKey(); return { secret, publicKey: p384.getPublicKey(secret, false) }; };
const signRaw = (k: Key, msg: Uint8Array): Uint8Array => p384.sign(sha384(msg), k.secret, { prehash: false, lowS: false });

/** A certificate for `subjectKey`, signed by `signer`. `extensions` undefined: a version 1 certificate. */
function cert(o: { subject: string; issuer: string; subjectKey: Key; signer: Key; extensions?: Uint8Array[] }): Uint8Array {
  const spki = seq(seq(EC_PUBLIC_KEY, SECP384R1), der(0x03, new Uint8Array([0]), o.subjectKey.publicKey));
  const tbs = seq(
    ...(o.extensions ? [der(0xa0, der(0x02, new Uint8Array([2])))] : []),
    der(0x02, new Uint8Array([1])),
    seq(ECDSA_SHA384),
    name(o.issuer),
    seq(der(0x17, utf8("200101000000Z")), der(0x17, utf8("490101000000Z"))),
    name(o.subject),
    spki,
    ...(o.extensions ? [der(0xa3, seq(...o.extensions))] : []),
  );
  return seq(tbs, seq(ECDSA_SHA384), der(0x03, new Uint8Array([0]), rawEcdsaSigToDer(signRaw(o.signer, tbs))));
}

const cborHead = (major: number, n: number): Uint8Array => {
  const m = major << 5;
  if (n < 24) return new Uint8Array([m | n]);
  if (n < 256) return new Uint8Array([m | 24, n]);
  if (n < 65536) return new Uint8Array([m | 25, Math.floor(n / 256), n % 256]);
  if (n < 2 ** 32) return new Uint8Array([m | 26, Math.floor(n / 2 ** 24) % 256, Math.floor(n / 2 ** 16) % 256, Math.floor(n / 256) % 256, n % 256]);
  const out = new Uint8Array(9); out[0] = m | 27;
  let v = BigInt(n);
  for (let i = 8; i >= 1; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
};
const cInt = (n: number) => cborHead(0, n);
const cBytes = (b: Uint8Array) => cat(cborHead(2, b.length), b);
const cText = (s: string) => { const b = utf8(s); return cat(cborHead(3, b.length), b); };
const cArr = (...items: Uint8Array[]) => cat(cborHead(4, items.length), ...items);
const cMap = (...entries: Array<[Uint8Array, Uint8Array]>) => cat(cborHead(5, entries.length), ...entries.flat());

/** A Nitro-shaped attestation document signed by `leafKey`. */
function attestation(o: { leafKey: Key; leaf: Uint8Array; cabundle: Uint8Array[]; pcr0?: Uint8Array; userData?: Uint8Array; timestampMs?: number }): string {
  const payload = cMap(
    [cText("module_id"), cText("i-0123456789abcdef0-enc0123456789abcdef")],
    [cText("digest"), cText("SHA384")],
    [cText("timestamp"), cInt(o.timestampMs ?? Date.UTC(2026, 0, 1))],
    [cText("pcrs"), cMap([cInt(0), cBytes(o.pcr0 ?? new Uint8Array(48).fill(0xab))])],
    [cText("certificate"), cBytes(o.leaf)],
    [cText("cabundle"), cArr(...o.cabundle.map(cBytes))],
    ...(o.userData ? ([[cText("user_data"), cBytes(o.userData)]] as Array<[Uint8Array, Uint8Array]>) : []),
  );
  const protectedHeader = cMap([cInt(1), cborHead(1, 34)]); // alg: ES384 (-35)
  const signature = signRaw(o.leafKey, encodeSigStructure(protectedHeader, payload));
  return Buffer.from(cArr(cBytes(protectedHeader), cMap(), cBytes(payload), cBytes(signature))).toString("base64");
}

/** root -> intermediate -> leaf, each piece overridable. */
function chain(o: { rootExt?: Uint8Array[]; intExt?: Uint8Array[]; leafExt?: Uint8Array[]; leafIssuer?: string; v1?: boolean } = {}) {
  const root = newKey(), int = newKey(), leaf = newKey();
  const v3 = o.v1 !== true;
  const rootCert = cert({ subject: "test root", issuer: "test root", subjectKey: root, signer: root, ...(v3 ? { extensions: o.rootExt ?? [basicConstraints(true), keyUsage(KU_CA)] } : {}) });
  const intCert = cert({ subject: "test intermediate", issuer: "test root", subjectKey: int, signer: root, ...(v3 ? { extensions: o.intExt ?? [basicConstraints(true, 0), keyUsage(KU_CA)] } : {}) });
  const leafCert = cert({ subject: "test leaf", issuer: o.leafIssuer ?? "test intermediate", subjectKey: leaf, signer: int, ...(v3 ? { extensions: o.leafExt ?? [basicConstraints(false), keyUsage(KU_LEAF)] } : {}) });
  return { rootDer: rootCert, cabundle: [rootCert, intCert], leaf: leafCert, leafKey: leaf };
}
const chainCheck = (reportB64: string, rootDer: Uint8Array) => verifyNitroAttestation(reportB64, { rootDer }).checks.find((c) => c.name === "Certificate chain");

/* ── M1: the path rules ────────────────────────────────────────────────── */

test("a well-formed chain (names, CA flags, key usage, path lengths) verifies under its own root", () => {
  const c = chain();
  const r = verifyNitroAttestation(attestation(c), { rootDer: c.rootDer });
  assert.equal(r.valid, true, JSON.stringify(r.checks));
  assert.equal(nitroCertificatePathProblem([...c.cabundle, c.leaf], c.rootDer), null);
});

test("an intermediate that is not a CA is refused, though every signature checks", () => {
  const c = chain({ intExt: [basicConstraints(false), keyUsage(KU_CA)] });
  const r = verifyNitroAttestation(attestation(c), { rootDer: c.rootDer });
  assert.equal(r.valid, false);
  assert.match(chainCheck(attestation(c), c.rootDer)!.detail, /certificate 1 signs a certificate but is not a CA/);
  const noBc = chain({ intExt: [keyUsage(KU_CA)] });
  assert.equal(verifyNitroAttestation(attestation(noBc), { rootDer: noBc.rootDer }).valid, false);
});

test("a CA whose keyUsage lacks keyCertSign is refused", () => {
  const c = chain({ intExt: [basicConstraints(true, 0), keyUsage(KU_LEAF)] });
  const r = verifyNitroAttestation(attestation(c), { rootDer: c.rootDer });
  assert.equal(r.valid, false);
  assert.match(r.checks.find((x) => x.name === "Certificate chain")!.detail, /keyUsage lacks keyCertSign/);
});

test("a path length constraint that the chain exceeds is refused", () => {
  const c = chain({ rootExt: [basicConstraints(true, 0), keyUsage(KU_CA)] });
  const r = verifyNitroAttestation(attestation(c), { rootDer: c.rootDer });
  assert.equal(r.valid, false);
  assert.match(r.checks.find((x) => x.name === "Certificate chain")!.detail, /certificate 0 allows 0 CA certificates below it, and the chain has 1/);
});

test("a leaf whose issuer name is not the certificate above it is refused, though that certificate signed it", () => {
  const c = chain({ leafIssuer: "someone else" });
  const r = verifyNitroAttestation(attestation(c), { rootDer: c.rootDer });
  assert.equal(r.valid, false);
  assert.match(r.checks.find((x) => x.name === "Certificate chain")!.detail, /certificate 2's issuer is not certificate 1's subject/);
});

test("a leaf whose keyUsage lacks digitalSignature is refused", () => {
  const c = chain({ leafExt: [basicConstraints(false), keyUsage(0x04)] });
  assert.equal(verifyNitroAttestation(attestation(c), { rootDer: c.rootDer }).valid, false);
});

test("a supplied root may sign version 1 certificates (no extensions), as the specification's test vectors do", () => {
  const c = chain({ v1: true });
  assert.equal(verifyNitroAttestation(attestation(c), { rootDer: c.rootDer }).valid, true);
  // Under the AWS root, a signer without basicConstraints is never a CA.
  assert.match(String(nitroCertificatePathProblem([...c.cabundle, c.leaf])), /issuer is not the trust root's subject|not a CA/);
});

test("real receipts: the AWS chain holds the path rules, and a chain missing a certificate does not", () => {
  const dir = new URL("../../src/__tests__/fixtures/", import.meta.url);
  for (const f of ["v12/proof-14.json", "v13/proof-2.json", "carrier6/proof.json"]) {
    const p = JSON.parse(readFileSync(new URL(f, dir), "utf8"));
    const d = decodeNitroAttestation(p.environment.attestation.reportB64);
    const full = [...d.doc.cabundle, d.doc.certificate];
    assert.equal(nitroCertificatePathProblem(full), null, f);
    assert.equal(verifyNitroAttestation(p.environment.attestation.reportB64).valid, true, f);
    // Drop one intermediate: the names no longer chain.
    const gap = [...full.slice(0, 2), ...full.slice(3)];
    assert.match(String(nitroCertificatePathProblem(gap)), /issuer is not certificate \d+'s subject/, f);
  }
});

/* ── M2: retirement windows under an explicit PCR0 list ────────────────── */

test("a published image is held to its retirement window when the caller names its own PCR0 list", async () => {
  const dir = new URL("../../src/__tests__/fixtures/", import.meta.url);
  const real = JSON.parse(readFileSync(new URL("v12/proof-14.json", dir), "utf8")) as BitGraphProof;
  const v12 = PUBLISHED_ENCLAVE_MEASUREMENTS.find((m) => m.version === "v12")!;
  const closes = imageRetiredAfterMs(v12.pcr0)!;
  const c = chain();
  const withDoc = (timestampMs: number): BitGraphProof => {
    const p = JSON.parse(JSON.stringify(real)) as BitGraphProof;
    const userData = new Uint8Array(Buffer.from(computeAttestationUserDataB64(p), "base64"));
    (p.environment as unknown as { attestation: { reportB64: string } }).attestation.reportB64 =
      attestation({ ...c, pcr0: new Uint8Array(Buffer.from(v12.pcr0, "hex")), userData, timestampMs });
    return p;
  };
  const late = withDoc(closes + 1);
  const inside = withDoc(closes - 86_400_000);
  const rootDer = c.rootDer;

  const byDefault = await verifyAttested({ proof: late, rootDer });
  assert.equal(byDefault.valid, false);
  assert.match(String(byDefault.reason), /v12 was retired/);
  const ownList = await verifyAttested({ proof: late, rootDer, pcr0: [v12.pcr0] });
  assert.equal(ownList.valid, false, "an explicit list no longer turns the window off");
  assert.match(String(ownList.reason), /v12 was retired/);
  const optedOut = await verifyAttested({ proof: late, rootDer, pcr0: [v12.pcr0], ignoreRetirement: true });
  assert.equal(optedOut.valid, true, optedOut.reason);
  const inWindow = await verifyAttested({ proof: inside, rootDer, pcr0: [v12.pcr0] });
  assert.equal(inWindow.valid, true, inWindow.reason);
});

/* ── L3: tree index walking past 2^31 ──────────────────────────────────── */

const leafOf = (i: number) => sha256(utf8(`leaf ${i}`));
const sib = (k: number) => sha256(utf8(`sibling ${k}`));

/** tree-member.ts's rule (an odd last node rises), written with BigInt as an independent reference. */
function riseRootRef(leaf: Uint8Array, index: bigint, files: bigint): { root: Uint8Array; path: Uint8Array[] } {
  let h = leaf, idx = index, n = files, k = 0;
  const path: Uint8Array[] = [];
  while (n > 1n) {
    if (!(idx === n - 1n && idx % 2n === 0n)) {
      const s = sib(k++); path.push(s);
      h = sha256(cat(new Uint8Array([1]), idx % 2n === 1n ? s : h, idx % 2n === 1n ? h : s));
    }
    idx /= 2n; n = (n + 1n) / 2n;
  }
  return { root: h, path };
}

/** RFC 9162 section 2.1.3.2, with BigInt, as an independent reference for merkleRootFromPath. */
function rfcRootRef(leaf: Uint8Array, index: bigint, size: bigint, path: Uint8Array[]): Uint8Array {
  let fn = index, sn = size - 1n, r = leaf;
  for (const p of path) {
    if (fn % 2n === 1n || fn === sn) {
      r = merkleNodeHash(p, r);
      while (fn % 2n === 0n && fn !== 0n) { fn /= 2n; sn /= 2n; }
    } else r = merkleNodeHash(r, p);
    fn /= 2n; sn /= 2n;
  }
  return r;
}

test("tree indexes past 2^31 walk to the right root", () => {
  const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
  for (const [index, files] of [[2 ** 31 + 5, 2 ** 31 + 6], [2 ** 32 + 1, 2 ** 32 + 3], [2 ** 40 - 2, 2 ** 40 - 1], [3, 7]] as const) {
    const leaf = leafOf(index);
    const ref = riseRootRef(leaf, BigInt(index), BigInt(files));
    assert.equal(treeRootFromPath(leaf, index, files, cat(...ref.path)), hex(ref.root), `tree-member ${index} of ${files}`);

    // RFC 9162: the path length is the number of levels where the node has a sibling; ceil(log2 size) bounds it.
    let len = 0;
    for (let fn = BigInt(index), sn = BigInt(files) - 1n; sn > 0n; ) {
      if (fn % 2n === 1n || fn !== sn) len++;
      else { while (fn % 2n === 0n && fn !== 0n) { fn /= 2n; sn /= 2n; } len++; }
      fn /= 2n; sn /= 2n;
    }
    for (let tryLen = Math.max(1, len - 2); tryLen <= len + 2; tryLen++) {
      const path = Array.from({ length: tryLen }, (_, k) => sib(k));
      const got = merkleRootFromPath(leaf, index, files, path);
      if (got === null) continue;
      assert.equal(hex(got), hex(rfcRootRef(leaf, BigInt(index), BigInt(files), path)), `fuse-merkle ${index} of ${files}, path ${tryLen}`);
    }
    assert.ok(Array.from({ length: 5 }, (_, d) => merkleRootFromPath(leaf, index, files, Array.from({ length: Math.max(1, len - 2) + d }, (_, k) => sib(k)))).some((x) => x !== null), `fuse-merkle accepts some path length for ${index} of ${files}`);
  }
});

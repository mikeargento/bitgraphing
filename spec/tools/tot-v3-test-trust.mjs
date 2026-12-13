// Test trust inputs for the bitgraph-tot-v3 vectors and for the v15 enclave's end-to-end test: a P-384 root and
// leaf certificate, a measurement and AWS-Nitro-shaped attestation documents, all from published seeds. They are not
// AWS's or BitGraph's; a checker accepts what they sign only when they are passed in.

import { createHash } from "node:crypto";
import { p384 } from "@noble/curves/nist.js";

const sha384 = (b) => new Uint8Array(createHash("sha384").update(b).digest());
const b64 = (b) => Buffer.from(b).toString("base64");
const utf8 = (s) => new TextEncoder().encode(s);

const cat = (...parts) => Uint8Array.from(parts.flatMap((p) => [...p]));
const cborHead = (major, n) => {
  const m = major << 5;
  if (n < 24) return Uint8Array.of(m | n);
  if (n < 256) return Uint8Array.of(m | 24, n);
  if (n < 65536) return Uint8Array.of(m | 25, n >> 8, n & 255);
  if (n < 4294967296) return Uint8Array.of(m | 26, (n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
  const out = new Uint8Array(9); out[0] = m | 27;
  let x = BigInt(n);
  for (let i = 8; i >= 1; i--) { out[i] = Number(x & 255n); x >>= 8n; }
  return out;
};
const cborInt = (n) => (n >= 0 ? cborHead(0, n) : cborHead(1, -1 - n));
const cborBytes = (b) => cat(cborHead(2, b.length), b);
const cborText = (t) => { const b = utf8(t); return cat(cborHead(3, b.length), b); };
const cborArray = (items) => cat(cborHead(4, items.length), ...items);
const cborMap = (entries) => cat(cborHead(5, entries.length), ...entries.flat());
const derLen = (n) => { if (n < 128) return Uint8Array.of(n); const b = []; for (let x = n; x > 0; x = Math.floor(x / 256)) b.unshift(x & 255); return Uint8Array.of(0x80 | b.length, ...b); };
const der = (tag, content) => cat(Uint8Array.of(tag), derLen(content.length), content);
const derSeq = (...parts) => der(0x30, cat(...parts));
const derInt = (bytes) => { let i = 0; while (i < bytes.length - 1 && bytes[i] === 0) i++; let b = bytes.subarray(i); if (b[0] & 0x80) b = cat(Uint8Array.of(0), b); return der(0x02, b); };
const OID_ECDSA_SHA384 = der(0x06, Uint8Array.of(0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03));
const OID_EC_PUBLIC_KEY = der(0x06, Uint8Array.of(0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01));
const OID_SECP384R1 = der(0x06, Uint8Array.of(0x2b, 0x81, 0x04, 0x00, 0x22));
const OID_CN = der(0x06, Uint8Array.of(0x55, 0x04, 0x03));
const name = (cn) => derSeq(der(0x31, derSeq(OID_CN, der(0x0c, utf8(cn)))));
const p384Key = (seedText) => { const sk = sha384(utf8(seedText)); return { sk, pk: p384.getPublicKey(sk, false) }; };
const signP384 = (sk, msg) => p384.sign(msg, sk); // SHA-384, RFC 6979, r || s
function cert(serial, subjectCn, subjectPk, issuerCn, issuerSk) {
  const tbs = derSeq(
    der(0xa0, der(0x02, Uint8Array.of(2))),
    der(0x02, Uint8Array.of(serial)),
    derSeq(OID_ECDSA_SHA384),
    name(issuerCn),
    derSeq(der(0x17, utf8("260101000000Z")), der(0x17, utf8("491231235959Z"))),
    name(subjectCn),
    derSeq(derSeq(OID_EC_PUBLIC_KEY, OID_SECP384R1), der(0x03, cat(Uint8Array.of(0), subjectPk))),
  );
  const sig = signP384(issuerSk, tbs);
  return derSeq(tbs, derSeq(OID_ECDSA_SHA384), der(0x03, cat(Uint8Array.of(0), derSeq(derInt(sig.subarray(0, 48)), derInt(sig.subarray(48, 96))))));
}
/** The seeds the bitgraph-tot-v3 vectors publish. */
export const TEST = {
  rootSeed: "bitgraph-tot-v3 TEST root key (NOT AWS, NOT A BITGRAPH KEY)",
  leafSeed: "bitgraph-tot-v3 TEST leaf key (NOT AWS, NOT A BITGRAPH KEY)",
  measurementSeed: "bitgraph-tot-v3 TEST measurement (NOT A BITGRAPH IMAGE)",
  ed25519Seed: "bitgraph-tot-v3 vector key (TEST ONLY, NOT A BITGRAPH KEY)",
  mldsaSeed: "bitgraph-tot-v3 vector ML-DSA-87 key (TEST ONLY, NOT A BITGRAPH KEY)",
  otherMldsaSeed: "bitgraph-tot-v3 vector other ML-DSA-87 key (TEST ONLY, NOT A BITGRAPH KEY)",
};

/** The root, the measurement and an attestation maker, from the seeds in TEST. */
export function testTrust() {
  const rootKey = p384Key(TEST.rootSeed), leaf = p384Key(TEST.leafSeed);
  const rootDer = cert(1, "bitgraph-tot-v3 TEST root", rootKey.pk, "bitgraph-tot-v3 TEST root", rootKey.sk);
  const leafDer = cert(2, "bitgraph-tot-v3 TEST leaf", leaf.pk, "bitgraph-tot-v3 TEST root", rootKey.sk);
  const TEST_PCR0 = sha384(utf8(TEST.measurementSeed));
  const TEST_MEASUREMENT = Buffer.from(TEST_PCR0).toString("hex");
  function attestation(userData, timestampMs) {
    const payload = cborMap([
      [cborText("module_id"), cborText("bitgraph-tot-v3-test-enclave")],
      [cborText("digest"), cborText("SHA384")],
      [cborText("timestamp"), cborInt(timestampMs)],
      [cborText("pcrs"), cborMap([[cborInt(0), cborBytes(TEST_PCR0)], [cborInt(1), cborBytes(new Uint8Array(48))]])],
      [cborText("certificate"), cborBytes(leafDer)],
      [cborText("cabundle"), cborArray([cborBytes(rootDer)])],
      [cborText("user_data"), cborBytes(userData)],
    ]);
    const protectedHeader = cborMap([[cborInt(1), cborInt(-35)]]);
    const sigStructure = cborArray([cborText("Signature1"), cborBytes(protectedHeader), cborBytes(new Uint8Array(0)), cborBytes(payload)]);
    return b64(cborArray([cborBytes(protectedHeader), cborMap([]), cborBytes(payload), cborBytes(signP384(leaf.sk, sigStructure))]));
  }
  return { rootDer, leafDer, TEST_PCR0, TEST_MEASUREMENT, attestation };
}

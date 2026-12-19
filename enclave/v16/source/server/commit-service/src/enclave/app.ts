// Copyright (c) Argento Computing Inc. All rights reserved. See LICENSE.

/**
 * The BitGraph enclave.
 *
 * This program runs inside an AWS Nitro Enclave and does one thing: bind. A bind takes one 32-byte SHA-256 digest
 * and, in one atomic action:
 *
 *   count N    draws a fresh nonce from the Nitro hardware RNG and signs it in its own record, the Trusted Origin
 *              Token (TOT). The digest plays no part in it, and nobody outside sees the nonce before the receipt.
 *   count N+1  binds the digest to that nonce and to the TOT's hash in a second record, linked to the receipt
 *              before it.
 *
 * Both records are signed by Ed25519 and by ML-DSA-87 (FIPS 204) over the same canonical bytes, and the hardware
 * attests the second. Only then does the counter move, by exactly two, and one receipt is released. If any step
 * fails, nothing is released and the counter does not move. A receipt released and then lost still leaves its two
 * counts used, so the gap shows.
 *
 * There is one sequence, bitgraph:main, and no other way to make a BitGraph. A bind that carries anything but its
 * digest is refused. The enclave receives a digest, never a file, and never transforms anything. The receipt format
 * is bitgraph-tot-v3 (spec/BITGRAPH-TOT-3.md).
 *
 * Each run is an epoch, with its own keys and a counter that starts at zero. Nothing links one epoch to another.
 *
 * On start:
 *   1. Make an Ed25519 key and an ML-DSA-87 key in memory, each seeded from the NSM and the CSPRNG together.
 *      Neither key leaves the enclave.
 *   2. Draw a start nonce from the NSM.
 *   3. epochId = SHA-256(Ed25519 public key + ":" + start nonce).
 *   4. Answer four requests: init, health, key and bind.
 *
 * Signing: build the complete record, canonicalize it, ask the NSM to attest its SHA-256 followed by the ML-DSA-87
 * key's SHA-256, then sign the same bytes with both keys.
 */

import { createServer, type Socket } from "node:net";
import { sha256 } from "@noble/hashes/sha256";
import { getPublicKeyAsync, signAsync, utils } from "@noble/ed25519";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { canonicalize } from "@mikeargento/bitgraph-verify/canonical";
import type { BitGraphProof, SignedBody, SlotAllocation } from "@mikeargento/bitgraph-verify";
import { NitroHost, DefaultNsmClient } from "@bitgraph/adapter-nitro";

// ---------------------------------------------------------------------------
// Ed25519 keypair: generated in enclave memory, never exported
// ---------------------------------------------------------------------------

// The key's seed draws on the NSM hardware RNG and Node's CSPRNG, hashed together, so it never rests on either alone.
let privateKey: Uint8Array;
let publicKey: Uint8Array;

// ---------------------------------------------------------------------------
// The NSM: randomness, measurement and attestation
// ---------------------------------------------------------------------------

const nsmClient = new DefaultNsmClient();
const nitroHost = new NitroHost({ nsmClient });

{
  const hw = await nitroHost.getFreshNonce();
  const sw = utils.randomPrivateKey();
  const seed = new Uint8Array(hw.length + sw.length);
  seed.set(hw, 0); seed.set(sw, hw.length);
  privateKey = sha256(seed);
}
publicKey = await getPublicKeyAsync(privateKey);
const publicKeyB64 = Buffer.from(publicKey).toString("base64");
console.log("[enclave] Ed25519 keypair generated in enclave memory (seed: NSM + CSPRNG)");
console.log(`[enclave] publicKey: ${publicKeyB64}`);

// ---------------------------------------------------------------------------
// ML-DSA-87 keypair: the second signature, made the same way, never exported
// ---------------------------------------------------------------------------

// The seed draws on the NSM hardware RNG and Node's CSPRNG, hashed together, as the Ed25519 key's does. The key dies
// with the epoch. Signing is hedged (the library adds fresh randomness to each signature), as FIPS 204 recommends.
let mldsaSecretKey: Uint8Array;
let mldsaPublicKey: Uint8Array;
{
  const hw = await nitroHost.getFreshNonce();
  const sw = crypto.getRandomValues(new Uint8Array(32));
  const seed = new Uint8Array(hw.length + sw.length);
  seed.set(hw, 0); seed.set(sw, hw.length);
  const keys = ml_dsa87.keygen(sha256(seed));
  mldsaSecretKey = keys.secretKey;
  mldsaPublicKey = keys.publicKey;
}
const mldsaPublicKeyB64 = Buffer.from(mldsaPublicKey).toString("base64");
const mldsaKeyHash = sha256(mldsaPublicKey);
const mldsaKeyHashB64 = Buffer.from(mldsaKeyHash).toString("base64");
console.log("[enclave] ML-DSA-87 keypair generated in enclave memory (seed: NSM + CSPRNG)");
console.log(`[enclave] ML-DSA-87 key hash: ${mldsaKeyHashB64}`);
/** ML-DSA-87, pure, empty context, over exactly the bytes Ed25519 signs. */
const mldsaSign = (bytes: Uint8Array): string => Buffer.from(ml_dsa87.sign(bytes, mldsaSecretKey)).toString("base64");

const measurement = await nitroHost.getMeasurement();
console.log(`[enclave] measurement (PCR0): ${measurement}`);
if (/^0+$/.test(measurement)) {
  console.warn(
    "[enclave] WARNING: measurement is all zeros: the enclave is running in debug mode.\n" +
    "[enclave] Proofs will contain a zero measurement. Redeploy without --debug-mode for production."
  );
}

// ---------------------------------------------------------------------------
// Epoch identity: computed once at start, included in every proof
// ---------------------------------------------------------------------------

const bootNonceBytes = await nitroHost.getFreshNonce();
const bootNonceB64 = Buffer.from(bootNonceBytes).toString("base64");
const epochId = Buffer.from(sha256(new TextEncoder().encode(publicKeyB64 + ":" + bootNonceB64))).toString("base64");
console.log(`[enclave] epochId: ${epochId}`);

// ---------------------------------------------------------------------------
// The one chain
// ---------------------------------------------------------------------------

const CHAIN_ID = "bitgraph:main";

const chain: {
  counter: bigint;
  lastProofHashB64: string | undefined;
} = { counter: 0n, lastProofHashB64: undefined };

// Nothing is bound before the host has called init.
let initialized = false;

// ---------------------------------------------------------------------------
// Bind, the one action: nonce at N, payload at N+1, one atomic action
// ---------------------------------------------------------------------------

async function handleBind(req: Record<string, unknown>): Promise<BitGraphProof> {
  // Checked before anything is drawn or counted. A bind carries its digest and nothing else.
  const digestB64 = req["digestB64"];
  if (typeof digestB64 !== "string" || Buffer.from(digestB64, "base64").length !== 32 || Buffer.from(digestB64, "base64").toString("base64") !== digestB64) {
    throw new Error("bind requires digestB64, a 32-byte SHA-256 digest in standard base64");
  }
  const extra = Object.keys(req).filter((k) => k !== "action" && k !== "digestB64");
  if (extra.length > 0) throw new Error(`bind takes only digestB64; refused: ${extra.sort().join(", ")}`);

  // Counts are local until everything has succeeded: a failure moves nothing.
  const nonceCount = chain.counter + 1n;
  const payloadCount = chain.counter + 2n;

  // Step 1: the nonce, from the hardware RNG, in its own signed record. The RNG takes no input: the digest does not
  // reach it. The record is bitgraph/slot/3, signed by both keys over the same bytes.
  const nonceB64 = Buffer.from(await nitroHost.getFreshNonce()).toString("base64");
  const slotBody = {
    version: "bitgraph/slot/3" as const,
    nonceB64,
    counter: String(nonceCount),
    epochId,
    publicKeyB64,
    mldsaKeyHashB64,
    chainId: CHAIN_ID,
  };
  const slotCanonical = canonicalize(slotBody);
  const slotRecord: SlotAllocation = {
    ...slotBody,
    signatureB64: Buffer.from(await signAsync(slotCanonical, privateKey)).toString("base64"),
    mldsaSignatureB64: mldsaSign(slotCanonical),
  };
  const slotHashB64 = Buffer.from(sha256(slotCanonical)).toString("base64");

  // Step 2: the payload at the very next count, bound to that nonce.
  const commitFields: BitGraphProof["commit"] = {
    nonceB64,
    counter: String(payloadCount),
    slotCounter: String(nonceCount),
    slotHashB64,
    epochId,
    atomic: true,
  };
  if (chain.lastProofHashB64 !== undefined) commitFields.prevB64 = chain.lastProofHashB64;
  (commitFields as Record<string, unknown>).chainId = CHAIN_ID;

  const signedBody: SignedBody = {
    version: "bitgraph/1",
    artifact: { hashAlg: "sha256", digestB64 },
    commit: commitFields,
    publicKeyB64,
    enforcement: "measured-tee",
    measurement,
    attestationFormat: "aws-nitro",
    mldsaKeyHashB64,
  };
  const finalCanonical = canonicalize(signedBody);
  // user_data: the signed body's hash, then the ML-DSA-87 key's hash, so the hardware-signed document names both.
  const userData = new Uint8Array(64);
  userData.set(sha256(finalCanonical), 0);
  userData.set(mldsaKeyHash, 32);
  const attestation = await nitroHost.getAttestation(userData);
  const signatureB64 = Buffer.from(await signAsync(finalCanonical, privateKey)).toString("base64");
  const mldsaSignatureB64 = mldsaSign(finalCanonical);

  const proof: BitGraphProof = {
    version: "bitgraph/1",
    artifact: signedBody.artifact,
    commit: signedBody.commit,
    signer: { publicKeyB64, signatureB64, mldsaPublicKeyB64, mldsaSignatureB64 },
    environment: {
      enforcement: "measured-tee",
      measurement,
      attestation: { format: attestation.format, reportB64: Buffer.from(attestation.report).toString("base64") },
    },
    slotAllocation: slotRecord,
  };

  // Everything succeeded. The receipt's hash is the last thing computed; only then does the chain move, by exactly
  // two counts.
  const proofHashB64 = Buffer.from(sha256(canonicalize(proof))).toString("base64");
  chain.counter = payloadCount;
  chain.lastProofHashB64 = proofHashB64;
  return proof;
}

// ---------------------------------------------------------------------------
// Request dispatcher: init, health, key, bind. Nothing else.
// ---------------------------------------------------------------------------

async function handleRequest(req: Record<string, unknown>): Promise<unknown> {
  switch (req["action"]) {
    case "init": {
      // Epochs are independent: no predecessor is read in or linked. init only opens the enclave for binds and
      // reports where the counter stands (0 on a fresh epoch); calling it again is harmless.
      initialized = true;
      console.log(`[enclave] epoch ${epochId.slice(0, 16)}... open for binds at counter ${chain.counter}`);
      return { counter: String(chain.counter), epochId, chains: 1 };
    }
    case "health":
      return { status: "ok", chains: 1, publicKeyB64, mldsaKeyHashB64, measurement, enforcement: "measured-tee", epochId };
    case "key":
      // What this enclave is: one atomic bind, nothing else, every record signed by both keys.
      return { publicKeyB64, mldsaPublicKeyB64, mldsaKeyHashB64, measurement, enforcement: "measured-tee", epochId, bind: "atomic", only: "bind", signatures: ["ed25519", "ml-dsa-87"] };
    case "bind":
      if (!initialized) throw new Error("not initialized: the host must call init before the first bind");
      return { proof: await handleBind(req) };
    default:
      return { error: `Unknown action: ${String(req["action"])}. This enclave does one thing: bind.` };
  }
}

// ---------------------------------------------------------------------------
// Listener (one request at a time, inside the boundary)
// ---------------------------------------------------------------------------

// Handlers await (NSM, signing), and Node runs other connections' handlers
// during an await, so every request runs under this lock: each bind is atomic
// inside the boundary, not only because the parent queues its requests.
let enclaveLock: Promise<unknown> = Promise.resolve();
function runExclusive<T>(fn: () => Promise<T>): Promise<T> {
  const run = enclaveLock.then(fn, fn);
  enclaveLock = run.catch(() => {});
  return run;
}

// allowHalfOpen: keep writable side open even when readable side ends
// (socat half-closes the connection after sending the request)
const server = createServer({ allowHalfOpen: true }, (socket: Socket) => {
  let buffer = "";
  socket.on("data", (chunk: Buffer) => {
    buffer += chunk.toString("utf8");
    let request: Record<string, unknown>;
    try {
      request = JSON.parse(buffer) as Record<string, unknown>;
    } catch {
      return; // not yet a complete JSON object
    }
    buffer = "";
    runExclusive(() => handleRequest(request))
      .then((response) => socket.end(JSON.stringify(response)))
      .catch((err) => socket.end(JSON.stringify({ error: `Enclave error: ${err instanceof Error ? err.message : String(err)}` })));
  });
  socket.on("error", (err) => {
    if (err.message !== "read ECONNRESET") console.error("[enclave] socket error:", err.message);
  });
});

// In a Nitro Enclave, there's no loopback network. We listen on a Unix
// domain socket and let socat bridge vsock:5000 → this socket.
const SOCKET_PATH = "/app/enclave.sock";
server.listen(SOCKET_PATH, () => {
  console.log(`[enclave] listening on ${SOCKET_PATH}`);
});

// Copyright (c) 2024-2026 Argento Computing Inc. Licensed under the MIT License. See LICENSE.

/**
 * bitgraph-core proof hash
 *
 * Canonical, deterministic proof hash computation.
 *
 * This is the LEDGER IDENTITY of a proof. It hashes a fixed SUBSET of the
 * signed body:
 *   - version, artifact, commit
 *   - publicKeyB64 (from signer)
 *   - enforcement, measurement (from environment)
 *   - attribution (if present)
 *   - attestationFormat (if attestation present)
 *
 * Used for:
 *   - S3 ledger key generation — proofs/{epoch}/{counter}-{proofHash}.json
 *   - Ethereum anchor binding
 *   - Proof deduplication and canonical identity
 *
 * ── THE FIELD LIST ABOVE IS FROZEN. DO NOT ADD TO IT. ──
 *
 * It is tempting to "fix" this function by adding `actor` and `policy`, which
 * ARE in the signed body the enclave signs. Doing so is a silent, permanent
 * break: this value is baked into every S3 object key already written, and
 * ledger verify() compares a recomputed value against the stored `proofHash`
 * field (packages/ledger/src/verify.ts). Widening the subset changes the hash
 * of every existing agency-bearing or policy-bearing proof, orphaning its key
 * and failing its hash check forever. The subset is a compatibility contract,
 * not an approximation of the signature.
 *
 * BitGraph has THREE distinct proof hashes. Confusing them is the single
 * easiest way to break the system, so they are spelled out here:
 *
 *   1. computeProofHash (this function) — signed-body SUBSET.
 *      Ledger identity and S3 key. Frozen. Not a signature-equivalent value.
 *
 *   2. SHA-256 of the FULL canonical signed body — what the Ed25519 signature
 *      actually covers, and what the enclave puts in the Nitro attestation's
 *      user_data. Reconstructed by verifier.ts (step 3) and, in the browser,
 *      by buildSignedBody()/proofHashB64() in website/src/lib/bitgraph.ts.
 *      For a proof with no `actor` and no `policy` this coincides with (1);
 *      for agency or policy proofs it does NOT. Use this for signature and
 *      attestation checks. Never use (1).
 *
 *   3. computeChainHash (below) — the WHOLE proof, minus ledger-added fields.
 *      This is what the enclave writes into the next proof's commit.prevB64
 *      and into epochLink.prevProofHashB64. Matching prevB64 against (1)
 *      silently fails to link real chains.
 *
 * packages/hosted/src/bitcoin-anchor.ts carries a deliberate inline copy of
 * (1) because Railway cannot resolve the monorepo package. It mirrors this
 * field list exactly and must continue to; if this list ever does change,
 * that copy changes with it in the same commit.
 *
 * Algorithm:
 *   1. Extract signed body fields
 *   2. canonicalize(signedBody) — recursive key sort, compact JSON, UTF-8
 *   3. SHA-256 of canonical bytes
 *   4. Base64-standard encode (RFC 4648 §4)
 *
 * IMPORTANT: All call sites MUST use this function. Do NOT compute
 * proof hashes ad-hoc with JSON.stringify or Object.keys().sort().
 * Non-recursive key sorting diverges on nested objects.
 */

import { canonicalize } from "./canonical.js";
import { sha256 } from "@noble/hashes/sha256";
import type { BitGraphProof } from "./types.js";
import { mldsaKeyHashB64, mldsaPublicKeyBytes } from "./mldsa.js";

/**
 * Compute the ledger identity hash of a BitGraph proof.
 *
 * Hashes the frozen signed-body subset described at the top of this file.
 * This is NOT the value the Ed25519 signature covers and NOT the attestation
 * user_data; for that, reconstruct the full signed body (verifier.ts step 3).
 *
 * @param proof - The full BitGraphProof object (or equivalent Record)
 * @returns Base64-standard encoded SHA-256 hash
 */
export function computeProofHash(proof: BitGraphProof | Record<string, unknown>): string {
  const p = proof as Record<string, unknown>;
  const signer = p.signer as { publicKeyB64: string } | undefined;
  const env = p.environment as { enforcement: string; measurement: string; attestation?: { format: string } } | undefined;

  const signedBody: Record<string, unknown> = {
    version: p.version,
    artifact: p.artifact,
    commit: p.commit,
    publicKeyB64: signer?.publicKeyB64,
    enforcement: env?.enforcement,
    measurement: env?.measurement,
  };

  // Include attribution if present
  if (p.attribution) {
    signedBody.attribution = p.attribution;
  }

  // Include attestation format if present
  if (env?.attestation) {
    signedBody.attestationFormat = env.attestation.format;
  }

  const bytes = canonicalize(signedBody as unknown as BitGraphProof);
  const hash = sha256(bytes);
  return base64(hash);
}

/**
 * Fields that are NOT produced by the enclave. They are appended to a proof
 * AFTER it is signed, by the ledger or the anchor service, purely as read-time
 * convenience. The enclave computed its chain hash before any of these
 * existed, so they MUST be excluded from computeChainHash — otherwise a
 * successor's `commit.prevB64` (computed by the enclave over the clean proof)
 * can never match.
 *
 *   proofHash — SHA-256 of the signed-body subset; added by the ledger at
 *               write time (see computeProofHash above).
 *   ethereum  — { blockNumber, blockHash }; added by the anchor service to
 *               anchor records after the transaction is mined. Purely
 *               redundant: the block hash is already in the signed
 *               `attribution.message` and the block number in
 *               `attribution.title`. Present only on Ethereum-anchor proofs.
 *
 * Any future ledger/service-added field must be added here as well.
 */
const LEDGER_ADDED_FIELDS: readonly string[] = ["proofHash", "ethereum"];

/**
 * Compute the CHAIN hash of a BitGraph proof: SHA-256 over the canonicalized
 * whole proof object, with the ledger/service-added fields removed.
 *
 * This is the value the enclave writes into the NEXT proof's
 * `commit.prevB64` (and into `epochLink.prevProofHashB64` at an epoch
 * boundary): the enclave hashes the entire assembled proof, before the ledger
 * or anchor service appends its convenience fields. To link a chain, match a
 * proof's `commit.prevB64` against `computeChainHash(predecessor)`.
 *
 * This differs from computeProofHash, which hashes only the signed-body
 * subset. The chain hash covers every enclave-produced field (signer
 * signature, attestation report, slot allocation, attribution, and so on), so
 * any change anywhere in a proof breaks the link from its successor.
 *
 * @param proof - The full BitGraphProof object (or equivalent Record). Any
 *   ledger/service-added field (see LEDGER_ADDED_FIELDS) is excluded before
 *   hashing.
 * @returns Base64-standard encoded SHA-256 hash
 */
export function computeChainHash(proof: BitGraphProof | Record<string, unknown>): string {
  const p = proof as Record<string, unknown>;
  let hashable: Record<string, unknown> = p;
  if (LEDGER_ADDED_FIELDS.some((k) => Object.prototype.hasOwnProperty.call(p, k))) {
    // Shallow copy without the ledger/service-added fields; the enclave hashed
    // the proof before these existed.
    hashable = {};
    for (const key of Object.keys(p)) {
      if (!LEDGER_ADDED_FIELDS.includes(key)) hashable[key] = p[key];
    }
  }
  const bytes = canonicalize(hashable as unknown as BitGraphProof);
  return base64(sha256(bytes));
}

/**
 * Does `prevB64` name `predecessor`? True when it is the predecessor's chain hash, taken with or without the
 * predecessor's `metadata`.
 *
 * `metadata` is unsigned and is added to a copy of a proof after the enclave made it (a tree member's block, the hourly
 * publication block), so the enclave's link was computed over the proof without it. A copy that has since gained
 * metadata must still link. The hash with metadata is tried as well, because a proof made with metadata already in
 * place is linked over the whole of it.
 */
export function chainLinkMatches(prevB64: string | undefined, predecessor: BitGraphProof | Record<string, unknown>): boolean {
  if (prevB64 === undefined) return false;
  if (prevB64 === computeChainHash(predecessor)) return true;
  if (!Object.prototype.hasOwnProperty.call(predecessor, "metadata")) return false;
  return prevB64 === computeChainHash(withoutMetadata(predecessor));
}

/** A shallow copy of a proof without its unsigned `metadata`. */
function withoutMetadata(proof: BitGraphProof | Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(proof as Record<string, unknown>)) if (k !== "metadata") out[k] = v;
  return out;
}

/**
 * The chain hash of a proof with its unsigned `metadata` left out: the same value for every copy of one proof,
 * whatever metadata a copy has gained. For telling whether two copies are the same record, not for checking a link
 * (use chainLinkMatches for that).
 */
export function computeChainHashWithoutMetadata(proof: BitGraphProof | Record<string, unknown>): string {
  return computeChainHash(withoutMetadata(proof));
}

// Base64-standard encode (works in both Node.js and browser).
function base64(hash: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(hash).toString("base64");
  }
  let binary = "";
  for (let i = 0; i < hash.length; i++) {
    binary += String.fromCharCode(hash[i]!);
  }
  return btoa(binary);
}

/**
 * Reconstruct the FULL canonical signed body: the bytes the Ed25519 signature
 * actually covers, and the bytes whose SHA-256 the enclave places in the Nitro
 * attestation's `user_data`.
 *
 * ⚠️ THIS IS HASH (2) IN THE LIST AT THE TOP OF THIS FILE, AND IT IS NOT
 * computeProofHash. For a proof carrying neither `actor` nor `policy` the two
 * coincide, which is why substituting one for the other survives every
 * ordinary proof and fails only on agency or policy proofs — a bug that hides
 * until the day the feature ships. That is exactly what happened: the offline
 * auditor compared the attestation's user_data against computeProofHash and
 * reported every declared recording as belonging to "some other proof",
 * turning a valid proof into a FALSE (2026-08-18, found on the first real
 * declaration, ledger position #12,010).
 *
 * Signature verification and attestation binding MUST both use this function
 * so they cannot drift apart again.
 */
export function buildSignedBody(proof: BitGraphProof | Record<string, unknown>): Record<string, unknown> {
  const p = proof as Record<string, unknown>;
  const signer = p.signer as { publicKeyB64?: string } | undefined;
  const env = p.environment as
    | { enforcement?: string; measurement?: string; attestation?: { format?: string } }
    | undefined;

  const body: Record<string, unknown> = {
    version: p.version,
    artifact: p.artifact,
    commit: p.commit,
    publicKeyB64: signer?.publicKeyB64,
    enforcement: env?.enforcement,
    measurement: env?.measurement,
  };
  if (env?.attestation !== undefined) body.attestationFormat = env.attestation.format;
  // bitgraph-tot-v3: a receipt that carries the epoch's ML-DSA-87 key signs its hash too, so both signatures name
  // both keys. Derived from the key the receipt carries; a key not in form gives a hash no signature can match.
  const mldsaKey = (signer as { mldsaPublicKeyB64?: unknown } | undefined)?.mldsaPublicKeyB64;
  if (mldsaKey !== undefined) body.mldsaKeyHashB64 = mldsaPublicKeyBytes(mldsaKey) !== null ? mldsaKeyHashB64(mldsaKey as string) : "";
  const agency = p.agency as { actor?: unknown } | undefined;
  if (agency !== undefined) body.actor = agency.actor;
  if (p.policy !== undefined) body.policy = p.policy;
  if (p.attribution !== undefined) body.attribution = p.attribution;
  return body;
}

/**
 * base64(SHA-256(canonical full signed body)). The value the enclave writes
 * into the attestation's user_data, and the digest the Ed25519 signature
 * covers. See buildSignedBody for why this is never computeProofHash.
 */
export function computeSignedBodyHash(proof: BitGraphProof | Record<string, unknown>): string {
  return base64(sha256(canonicalize(buildSignedBody(proof) as unknown as BitGraphProof)));
}

/**
 * base64 of what the attestation document's user_data must hold for this proof. Up to bitgraph-tot-v2 that is the
 * signed body's hash alone (32 bytes). A bitgraph-tot-v3 receipt, which carries the epoch's ML-DSA-87 key, binds
 * the key in the hardware-signed document too: the signed body's hash, then SHA-256 of the key (64 bytes).
 */
export function computeAttestationUserDataB64(proof: BitGraphProof | Record<string, unknown>): string {
  const bodyHash = sha256(canonicalize(buildSignedBody(proof) as unknown as BitGraphProof));
  const mldsaKey = ((proof as Record<string, unknown>).signer as { mldsaPublicKeyB64?: unknown } | undefined)?.mldsaPublicKeyB64;
  if (mldsaKey === undefined) return base64(bodyHash);
  const key = mldsaPublicKeyBytes(mldsaKey);
  if (key === null) return "";
  const both = new Uint8Array(64);
  both.set(bodyHash, 0);
  both.set(sha256(key), 32);
  return base64(both);
}

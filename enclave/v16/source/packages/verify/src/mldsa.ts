// Copyright (c) 2024-2026 Argento Computing Inc. Licensed under the MIT License. See LICENSE.

/**
 * The second signature of a bitgraph-tot-v3 receipt (spec/BITGRAPH-TOT-3.md): ML-DSA-87 (FIPS 204), pure ML-DSA
 * with an empty context, over exactly the canonical bytes Ed25519 signs. From enclave v15 each record, the TOT and
 * the signed body, carries both signatures, and a receipt is valid only when all of them verify.
 *
 * The epoch's ML-DSA public key travels in the receipt (signer.mldsaPublicKeyB64). Its SHA-256 is named in both
 * signed records (mldsaKeyHashB64) and is the second half of the attestation's user_data, so the key is tied to the
 * measured enclave by the hardware-signed document and to each record by both signatures.
 */

import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha256";

/** The TOT record version that carries both signatures. */
export const SLOT_VERSION_3 = "bitgraph/slot/3";

/** ML-DSA-87 sizes in bytes (FIPS 204, table 2). */
export const MLDSA87_PUBLIC_KEY_BYTES = 2592;
export const MLDSA87_SIGNATURE_BYTES = 4627;

function b64ToBytes(s: string): Uint8Array | null {
  if (typeof s !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) return null;
  try {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function bytesToB64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]!);
  return btoa(s);
}

/** The key, decoded, when the value is a 2,592-byte ML-DSA-87 public key in canonical base64; otherwise null. */
export function mldsaPublicKeyBytes(publicKeyB64: unknown): Uint8Array | null {
  if (typeof publicKeyB64 !== "string") return null;
  const b = b64ToBytes(publicKeyB64);
  if (b === null || b.length !== MLDSA87_PUBLIC_KEY_BYTES || bytesToB64(b) !== publicKeyB64) return null;
  return b;
}

/** base64(SHA-256(the decoded ML-DSA public key)): what both signed records name as mldsaKeyHashB64. */
export function mldsaKeyHashB64(publicKeyB64: string): string {
  const b = mldsaPublicKeyBytes(publicKeyB64);
  if (b === null) throw new TypeError("not an ML-DSA-87 public key in canonical base64");
  return bytesToB64(sha256(b));
}

/**
 * Verify one ML-DSA-87 signature (pure, empty context) over `message` with the key `publicKeyB64`. Returns null when
 * it verifies, or why not.
 */
export function mldsaVerifyProblem(signatureB64: unknown, message: Uint8Array, publicKeyB64: unknown, what: string): string | null {
  const pk = mldsaPublicKeyBytes(publicKeyB64);
  if (pk === null) return `signer.mldsaPublicKeyB64 must be a ${MLDSA87_PUBLIC_KEY_BYTES}-byte ML-DSA-87 public key in canonical base64`;
  const sig = typeof signatureB64 === "string" ? b64ToBytes(signatureB64) : null;
  if (sig === null || sig.length !== MLDSA87_SIGNATURE_BYTES || bytesToB64(sig) !== signatureB64) {
    return `${what} must be a ${MLDSA87_SIGNATURE_BYTES}-byte ML-DSA-87 signature in canonical base64`;
  }
  let ok = false;
  try {
    ok = ml_dsa87.verify(sig, message, pk);
  } catch {
    ok = false;
  }
  return ok ? null : `${what} (ML-DSA-87) does not verify`;
}

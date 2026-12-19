// Copyright (c) Argento Computing Inc. All rights reserved. See LICENSE.

/**
 * The enclave's link to the Nitro Security Module (NSM), the hardware inside every AWS Nitro Enclave.
 *
 * It asks the NSM for three things: random bytes, the enclave's measurement (PCR0), and an attestation document over
 * bytes the enclave chooses. Each request goes through nsm_ioctl, a small C program built into the image from
 * nsm_ioctl.c, which writes the request to /dev/nsm and returns the answer. Requests and answers are CBOR.
 */

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { decode, encode } from "cbor2";

// ---------------------------------------------------------------------------
// NSM types (minimal subset needed by this adapter)
// ---------------------------------------------------------------------------

interface NsmPcrResponse {
  lock: boolean;
  data: Uint8Array;
}

interface NsmRandomResponse {
  random: Uint8Array;
}

interface NsmAttestationResponse {
  document: Uint8Array;
}

// ---------------------------------------------------------------------------
// NsmClient
// ---------------------------------------------------------------------------

export interface NsmClient {
  request(request: Record<string, unknown>): Promise<Record<string, unknown>>;
}

const DEFAULT_NSM_BINARY = "/usr/local/bin/nsm_ioctl";

export class DefaultNsmClient implements NsmClient {
  readonly #nsmBinaryPath: string | undefined;

  constructor(opts?: { nsmBinaryPath?: string }) {
    this.#nsmBinaryPath = opts?.nsmBinaryPath;
  }

  #getBinaryPath(): string {
    const path = this.#nsmBinaryPath ?? DEFAULT_NSM_BINARY;
    if (!existsSync(path)) {
      throw new NsmIoctlError(`DefaultNsmClient: nsm_ioctl not found at ${path}`);
    }
    return path;
  }

  #encodeRequest(request: Record<string, unknown>): Uint8Array {
    const entries = Object.entries(request);
    if (entries.length !== 1) {
      throw new TypeError(
        "NsmClient.request: expected exactly one command key, got " +
          JSON.stringify(Object.keys(request))
      );
    }

    const [cmd, args] = entries[0]!;

    if (args === null || args === undefined) {
      return encode(cmd);
    }

    const cleanArgs: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(args as Record<string, unknown>)) {
      if (v !== null && v !== undefined) {
        cleanArgs[k] = v;
      }
    }

    return encode({ [cmd]: cleanArgs });
  }

  async request(
    request: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    const binaryPath = this.#getBinaryPath();
    const reqBytes = this.#encodeRequest(request);

    const result = spawnSync(binaryPath, [], {
      input: reqBytes,
      maxBuffer: 64 * 1024,
      timeout: 10_000,
    });

    if (result.error) {
      throw new NsmIoctlError(
        "nsm_ioctl process error: " + result.error.message
      );
    }

    const stderr = result.stderr?.toString().trim();
    if (result.status !== 0) {
      throw new NsmIoctlError(
        `nsm_ioctl exited with code ${result.status}: ${stderr ?? "unknown error"}`
      );
    }

    if (!result.stdout || result.stdout.length === 0) {
      throw new NsmIoctlError("nsm_ioctl returned empty response");
    }

    const decoded = decode(result.stdout) as Record<string, unknown>;
    return decoded;
  }
}

export class NsmIoctlError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "NsmIoctlError";
  }
}

// ---------------------------------------------------------------------------
// NitroHost options
// ---------------------------------------------------------------------------

export interface NitroHostOptions {
  pcrIndex?: number;
  nsmClient?: NsmClient;
}

// ---------------------------------------------------------------------------
// NitroHost
// ---------------------------------------------------------------------------

export class NitroHost {
  readonly #pcrIndex: number;
  readonly #nsm: NsmClient;

  constructor(opts: NitroHostOptions = {}) {
    this.#pcrIndex = opts.pcrIndex ?? 0;
    this.#nsm = opts.nsmClient ?? new DefaultNsmClient();
  }

  async getMeasurement(): Promise<string> {
    const resp = await this.#nsm.request({
      DescribePCR: { index: this.#pcrIndex },
    });

    const pcr = resp["DescribePCR"] as NsmPcrResponse | undefined;
    if (!pcr || !(pcr.data instanceof Uint8Array)) {
      throw new Error(
        `NitroHost: unexpected NSM DescribePCR response for PCR${this.#pcrIndex}`
      );
    }

    return Buffer.from(pcr.data).toString("hex");
  }

  async getFreshNonce(): Promise<Uint8Array> {
    const resp = await this.#nsm.request({ GetRandom: null });

    const random = resp["GetRandom"] as NsmRandomResponse | undefined;
    if (!random || !(random.random instanceof Uint8Array)) {
      throw new Error("NitroHost: unexpected NSM GetRandom response");
    }
    // The NSM answers with up to 256 random bytes. The first 32 (256 bits) are the nonce: fewer is refused, so a short
    // answer releases nothing.
    if (random.random.length < 32) {
      throw new RangeError(
        `NitroHost: NSM GetRandom returned only ${random.random.length} bytes; expected at least 32`
      );
    }

    return random.random.slice(0, 32);
  }

  async getAttestation(
    userData?: Uint8Array
  ): Promise<{ format: string; report: Uint8Array }> {
    const attestationArgs: Record<string, unknown> = {};
    if (userData && userData.length > 0) {
      attestationArgs["user_data"] = userData;
    }

    const resp = await this.#nsm.request({
      Attestation: attestationArgs,
    });

    const attestation = resp["Attestation"] as NsmAttestationResponse | undefined;

    if (!attestation || !(attestation.document instanceof Uint8Array)) {
      throw new Error("NitroHost: unexpected NSM Attestation response");
    }

    return { format: "aws-nitro", report: attestation.document };
  }
}

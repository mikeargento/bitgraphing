# BitGraph

**Hardware-backed provenance receipts for digital records.**

Made within Trusted Execution Environments (TEEs).

[![npm @mikeargento/bitgraph-verify](https://img.shields.io/npm/v/@mikeargento/bitgraph-verify?label=%40mikeargento%2Fbitgraph-verify&color=cb3837)](https://www.npmjs.com/package/@mikeargento/bitgraph-verify)
[![npm @mikeargento/bitgraph-audit](https://img.shields.io/npm/v/@mikeargento/bitgraph-audit?label=%40mikeargento%2Fbitgraph-audit&color=cb3837)](https://www.npmjs.com/package/@mikeargento/bitgraph-audit)
[![Website](https://img.shields.io/badge/bitgraph.ing-live-0065A4)](https://bitgraph.ing)

Send a file's SHA-256 fingerprint; the file never leaves your systems. Inside an AWS Nitro Enclave running published
code, BitGraph binds it to the next position in a numbered sequence, right behind a one-time Trusted Origin Token (TOT)
nobody could predict, in a single atomic operation. You get back a small, portable receipt anyone can verify offline,
without trusting BitGraph or the system that stores your records.

[Make a BitGraph](https://bitgraph.ing/demos) · [How it works](https://bitgraph.ing/how) · [Demos](https://bitgraph.ing/examples) · [Use cases](https://bitgraph.ing/use-cases) · [Developers](https://bitgraph.ing/integrate) · [Receipts](https://bitgraph.ing/records) · [Licensing](https://bitgraph.ing/licensing)

This repository holds the source those receipts are checked against: every published enclave image, the receipt
formats with test vectors, an offline checker, and the steps to rebuild an image and get the same measurement.

## What makes BitGraph different?

- **Hardware-enforced recording.** Published code runs inside a secure enclave (TEE), with cryptographic attestation
  that lets anyone verify which code was running.
- **Single-use Trusted Origin Tokens.** Every recording receives a fresh, unpredictable token generated and consumed in
  one atomic operation.
- **Verifiable order.** Each recording occupies a distinct, numbered position within its recording sequence.
- **Independently audited clock.** Every minute, the hardware's clock is checked against independent Roughtime time
  servers, and each check is itself a BitGraph.
- **Independent verification.** Anyone can verify a receipt offline, without contacting BitGraph or accessing the
  original database.
- **Private by design.** Only the digital fingerprint is submitted. Your records never leave your systems.
- **Portable proof.** A small, self-contained receipt travels with your record across organizations, platforms and
  storage systems.
- **No blockchain required.** No distributed ledger, consensus network, cryptocurrency or wallet.

## How it works

You send the SHA-256 of a file. Inside an AWS Nitro enclave, one atomic action binds it:

1. A SHA-256 digest arrives. The enclave accepts exactly 32 bytes.
2. The enclave draws 32 random bytes from the Nitro Secure Module, with no input from the request, and signs them as a
   Trusted Origin Token (TOT) at count N.
3. It binds the digest at count N+1, together with the TOT's hash and the hash of the previous receipt, signed with
   Ed25519 and ML-DSA-87 (FIPS 204).
4. The hardware attests the signed record, the counter moves by exactly two, and the receipt is released. If any step
   fails, nothing is released and the counter does not move.

The result is a receipt: one small JSON file, about 23 KB, kept next to the record. No position can be reserved ahead of
time and filled in later, not by you and not by BitGraph.

Each start of the enclave is a new epoch, with new keys made inside it and a count from zero; on bitgraph.ing an epoch
runs for one UTC day. Within an epoch, positions give the order of records; across epochs, the time AWS signs into each
receipt is the evidence of order.

Many items can be bound at once as an RFC 6962 Merkle tree in one action, each proving its own inclusion. And anything
built from a token's number, an AI answer, a test, a generated image, could not have been prepared before the token
existed.

The protocol reference, with the mechanism, the threat model and comparisons with signatures, RFC 3161 timestamps,
transparency logs and blockchains: [bitgraph.ing/how](https://bitgraph.ing/how).

## What a receipt establishes

1. **Position.** These exact bytes were bound at count N+1 of one enclave's sequence, immediately after a fresh TOT at
   count N. Nothing was counted between them. Each receipt carries the hash of the one before it, so checking a run of
   receipts shows any gap.
2. **Origin of the record.** The bind was performed by an enclave build whose measurement (PCR0) is published, as AWS
   Nitro attests for that exact receipt.

It also carries the time the hardware signed.

It does not establish when the content was made, who made it, or whether it is true. An old file bound today gets a new
position. A single receipt also cannot show that nothing else was recorded.

You trust AWS Nitro's hardware and the published enclave image, not BitGraph's servers, storage or word: a receipt checks
offline whether or not BitGraph is still running.

The logic of the v16 bind is modeled line by line in Lean, and the model is formally verified:
[the formal proof](https://bitgraph.ing/how/code#the-formal-proof).

## Check a real receipt

Verify a production receipt offline, pinned to the published v16 measurement. It is BitGraph `+pKu54nZqT0P`, the
ChatGPT picture in the [Copies](https://bitgraph.ing/examples#copies) demo:

```bash
curl -O https://bitgraph.ing/evaluate/chatgpt.png -O https://bitgraph.ing/evaluate/chatgpt.png.bitgraph.json
npx @mikeargento/bitgraph-sdk verify chatgpt.png --proof chatgpt.png.bitgraph.json \
  --pcr0 fe0e03e61b5967e8ff4a4dd69a48cb81287463b14fcbca8af89bc50d1418c88b8a006be4c50504b57a1370b397084aec
```

```
TRUE

  These exact bytes were bound by BitGraph's published enclave image v16, as the AWS Nitro hardware
  attests, at 2026-12-20T17:57:10.333Z. This says where and when the bytes were bound, not when or how
  they were made.
```

Then edit any field of the receipt, or one byte of the file, and verify again: each change fails, for its own reason,
with exit code 2. The whole guide, with every tamper case and its expected result:
[Evaluate](https://bitgraph.ing/integrate/evaluate).

## The source receipts are checked against

Every BitGraph receipt carries an attestation signed by AWS Nitro hardware. Inside it is the PCR0 of the enclave image that made the receipt: a measurement of exactly what that enclave was running. The measurement means something because anyone can rebuild the image from its source and get the same PCR0.

This repository holds:

| Folder | What it is |
|---|---|
| `enclave/v16/` | The enclave image live since 2026-12-19. It makes the same receipts as v15, and the image holds only what runs. PCR0 `fe0e03e6…4aec`. |
| `enclave/v15/` | The image from 2026-12-13 to 2026-12-19: every record signed by Ed25519 and ML-DSA-87. PCR0 `b36972d1…75b7`. |
| `enclave/v14/` | The image from 2026-12-04 to 2026-12-13. PCR0 `10273c68…c52f`. |
| `enclave/v13/` | The image from 2026-10-19 to 2026-12-04. PCR0 `adaad0be…692f`. |
| `spec/` | Today's receipt format (`BITGRAPH-TOT-3.md`) and the other specs (`BITGRAPH-TOT-1.md`, `BITGRAPH-TOT-2.md`, `SPEC-v2.md`, `SPEC.md`, `CARRIER-4.md`), with test vectors, and the clock audit's record (`BITGRAPH-HEARTBEAT-1.md`). |
| `checker/` | The offline checker: one HTML file that checks a receipt in a browser with no network, with its source. |
| `docs/` | The audit bundle format (`BUNDLE-FORMAT.md`) and how to audit a bundle (`HOW-TO-AUDIT.md`). |
| `PCR0S` | Each version's published PCR0, in full. |

Each `enclave/vN/` folder has the version's source archive, `bitgraph-enclave-vN.tar.gz` (exactly the files the image's Dockerfile copies, plus the pinned build steps in `server/commit-service/reproducible-build/`), and the same files unpacked in `source/` so they can be read here. `enclave/SHA256SUMS` gives each archive's SHA-256.

## Check a receipt's enclave

1. Find the PCR0 in the receipt (its receipt page shows it under "Signed by the hardware"), and the version it belongs to in `PCR0S`.
2. Check the archive: `cd enclave && sha256sum -c SHA256SUMS`.
3. Rebuild it on a linux/amd64 machine with Docker and git. The build must run as user 1000 with umask 0002: the build context's owner and file modes reach the image, and other settings build a different PCR0.

   ```bash
   mkdir build && tar -xzf enclave/v16/bitgraph-enclave-v16.tar.gz -C build
   cd build/bitgraph-enclave-v16
   git init -q && git add -A && git -c user.name=rebuild -c user.email=rebuild@localhost commit -qm source
   umask 0002
   bash server/commit-service/reproducible-build/build-eif.sh HEAD ../out
   cat ../out/pcr0.txt
   ```

   Run it as a user whose id is 1000. `server/commit-service/reproducible-build/PINS.md` lists every pinned input; the script checks AWS's kernel and init blobs against their pinned hashes.
4. Compare the printed PCR0 with the receipt's. If they are equal, the receipt was made by this code.

The workflow in `.github/workflows/rebuild-enclave.yml` runs the same steps on GitHub's Linux machines: in a fork, open Actions, choose "Rebuild an enclave image from its archive", pick a version, and run it. v14 was rebuilt this way from its archive on 2026-12-08 and matched. v15 was rebuilt from its archive on the production host on 2026-12-13 and matched, and v16 on 2026-12-19.

**v13 does not rebuild from Alpine's live package servers any more.** Its Dockerfile pins `musl` and `musl-dev` at `1.2.5-r23`, and Alpine now serves only `1.2.5-r24`, so the build stops at the package install. The source here is exactly the source of that image; rebuilding it needs those r23 packages from a snapshot of Alpine's repositories. v14 pins `1.2.5-r24`.

## Check a receipt itself

The checker is on npm as [`@mikeargento/bitgraph-verify`](https://www.npmjs.com/package/@mikeargento/bitgraph-verify), with its source inside the package; so is the auditor for a whole bundle of receipts, [`@mikeargento/bitgraph-audit`](https://www.npmjs.com/package/@mikeargento/bitgraph-audit). It checks a receipt offline: the signatures, the AWS attestation, and that the PCR0 is one of the published ones above. Every receipt can also be checked on its page at [bitgraph.ing/records](https://bitgraph.ing/records).

To check one in a browser with no network, keep [`checker/bitgraph-check.html`](checker/bitgraph-check.html): one file that runs the same checks, with its source, SHA-256 and rebuild steps in [`checker/`](checker/).

## The rest of BitGraph

The website and the other tools are not in this repository. Each new enclave version is added here, with its archive and PCR0, before or when it goes live.

## License

See [LICENSE](LICENSE). Anyone may copy, build and run this code to verify BitGraph receipts and to reproduce and audit the published enclave measurements.

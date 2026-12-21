# BitGraph

**Digital records for the artificial era.**

BitGraph gives every file a one-of-one receipt. No ledger or blockchain required.

Hardware-backed provenance receipts for digital records. Let anyone verify your records without trusting the system that
stores them.

[![npm @mikeargento/bitgraph-verify](https://img.shields.io/npm/v/@mikeargento/bitgraph-verify?label=%40mikeargento%2Fbitgraph-verify&color=cb3837)](https://www.npmjs.com/package/@mikeargento/bitgraph-verify)
[![npm @mikeargento/bitgraph-audit](https://img.shields.io/npm/v/@mikeargento/bitgraph-audit?label=%40mikeargento%2Fbitgraph-audit&color=cb3837)](https://www.npmjs.com/package/@mikeargento/bitgraph-audit)
[![Website](https://img.shields.io/badge/bitgraph.ing-live-0065A4)](https://bitgraph.ing)

Send the SHA-256 fingerprint of a file. The file never leaves your systems. You get back a small, portable receipt,
signed and attested by the hardware, that anyone can verify without contacting BitGraph or any other server.

Inside an AWS Nitro Enclave running published, measured code, BitGraph generates a Trusted Origin Token (TOT), a
one-time random number nobody can predict, and binds your fingerprint to the very next position in a numbered
sequence. Both happen in a single atomic operation.

The receipt carries its own evidence: the file's fingerprint, its position, the token, two signatures and AWS's
attestation of the exact code that made it. Change one byte of the file and the receipt no longer matches. Checking
it needs no network, no account and nothing of BitGraph's still running.

This repository holds the source those receipts are checked against: every published enclave image, the receipt
formats with test vectors, and the steps to rebuild an image and get the same measurement.

## What a receipt establishes

1. **Position.** These exact bytes were bound at count N+1 of one enclave's sequence, immediately after a fresh TOT
   at count N. Nothing was counted between them, and no count is given out twice. Each receipt carries the hash of the
   one before it, so checking a run of receipts shows any gap.
2. **The program.** The binding was done by a specific enclave build whose measurement (PCR0) is published, with its
   build steps pinned, as AWS Nitro hardware attests in a document signed for that exact receipt.
3. **Time, as evidence.** The attestation carries a time signed by AWS, the same root the receipt already rests on. The
   claim is the position; the time comes with it.

Every record is signed twice, with Ed25519 and with ML-DSA-87 (FIPS 204). The TOT is drawn from the hardware after the
fingerprint arrives, with no input from the request, so no position can be reserved ahead of time and filled in later.

The enclave restarts once a day, at 23:59 UTC. Each run is an epoch with a new key made inside the enclave and a count
that starts from zero. Within an epoch, positions give the order of records; across epochs, the attested time does.
Epochs are not chained to each other: each stands on its own key and attestation.

A receipt does not establish when content was created, who made it, or that it is true. It binds bytes; an old file
can be bound today. A single receipt also cannot show that nothing else was recorded. The trust root is the measured
enclave and its AWS attestation, and nothing else is needed to verify a receipt.

Many items can be bound at once as an RFC 6962 Merkle tree in one action, each proving its own inclusion. Content that
contains the random number from a BitGraph's TOT was made after that BitGraph.

The protocol reference, with the mechanism, the threat model and comparisons with signatures, RFC 3161 timestamps,
transparency logs and blockchains: [bitgraph.ing/how](https://bitgraph.ing/how).

## Check a real receipt

Verify a production receipt offline, pinned to the published v16 measurement. It is BitGraph `-pKu54nZqT0P`, the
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

This repository holds that source, and nothing else from BitGraph:

| Folder | What it is |
|---|---|
| `enclave/v16/` | The enclave image live since 2026-12-19. It makes the same receipts as v15, and the image holds only what runs. PCR0 `fe0e03e6…4aec`. |
| `enclave/v15/` | The image from 2026-12-13 to 2026-12-19: every record signed by Ed25519 and ML-DSA-87. PCR0 `b36972d1…75b7`. |
| `enclave/v14/` | The image from 2026-12-04 to 2026-12-13. PCR0 `10273c68…c52f`. |
| `enclave/v13/` | The image from 2026-10-19 to 2026-12-04. PCR0 `adaad0be…692f`. |
| `spec/` | The receipt formats (`BITGRAPH-TOT-1.md`, `BITGRAPH-TOT-2.md`, `BITGRAPH-TOT-3.md`, `SPEC-v2.md`, `SPEC.md`, `CARRIER-4.md`), with test vectors. |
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

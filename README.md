```text
#######\  ##\   ##\      ######\                               ##\
##  __##\ \__|  ## |    ##  __##\                              ## |
## |  ## |##\ ######\   ## /  \__| ######\  ######\   ######\  #######\
#######\ |## |\_##  _|  ## |####\ ##  __##\ \____##\ ##  __##\ ##  __##\
##  __##\ ## |  ## |    ## |\_## |## |  \__|####### |## /  ## |## |  ## |
## |  ## |## |  ## |##\ ## |  ## |## |     ##  __## |## |  ## |## |  ## |
#######  |## |  \####  |\######  |## |     \####### |#######  |## |  ## |
\_______/ \__|   \____/  \______/ \__|      \_______|##  ____/ \__|  \__|
                                                     ## |
                                                     ## |
                                                     \__|
```

[![npm @mikeargento/bitgraph-verify](https://img.shields.io/npm/v/@mikeargento/bitgraph-verify?label=%40mikeargento%2Fbitgraph-verify&color=cb3837)](https://www.npmjs.com/package/@mikeargento/bitgraph-verify)
[![npm @mikeargento/bitgraph-audit](https://img.shields.io/npm/v/@mikeargento/bitgraph-audit?label=%40mikeargento%2Fbitgraph-audit&color=cb3837)](https://www.npmjs.com/package/@mikeargento/bitgraph-audit)
[![Website](https://img.shields.io/badge/bitgraph.ing-live-0065A4)](https://bitgraph.ing)

The utility of non-fungible tokens (NFTs) without ownership or speculation.

## Trusted Origin Token (TOT)

A Trusted Origin Token is a random number that cannot be predicted, made on demand in secure hardware and
consumed exactly once by one thing: a file, record, AI answer, image, instruction, anything digital. Anyone can check
its receipt offline, now or years from now. No blockchain, wallet or ledger is required. Anything that verifiably
depends on a TOT could not have existed before it.

## What a BitGraph establishes

1. **Position.** These exact bytes were bound at count N+1 of one enclave's sequence, immediately after a fresh TOT
   at count N. Nothing was counted between them, no count is given out twice, and each receipt carries the hash of the one
   before it, so gaps show.
2. **The program.** The binding was done by a specific enclave build whose measurement (PCR0) is published, with its
   build steps pinned, as AWS Nitro hardware attests in a document signed for that exact receipt.
3. **Time, as evidence.** The attestation carries a time signed by AWS, the same root the receipt already rests on. The
   claim is the position; the time comes with it.

The enclave restarts once a day, at 23:59 UTC. Each run is an epoch with a new key made inside the enclave and a count
that starts from zero. An epoch normally ends with a closing BitGraph in its own sequence, which marks its final count. Epochs
are not chained to each other: each stands on its own key and attestation, and order across epochs comes from the
attested time or from one record citing another.

A BitGraph does not establish when content was created, who made it, or that it is true. It binds bytes. An old file
can be bound today. The trust root is the measured enclave and its AWS attestation, and nothing else is needed to
verify a receipt. Anyone who wants an outside anchor, such as an RFC 3161 timestamp or a transparency log, can add one
to a receipt afterward; that is not part of BitGraph.

Many items are bound at once as an RFC 6962 Merkle tree in one action, and each proves its own inclusion. Two
BitGraphs bracket everything bound between them, and content that contains the random number from a BitGraph's TOT was made after that
BitGraph.

Full mechanism, threat model and comparisons with signatures, RFC 3161, transparency logs, blockchain anchoring and C2PA:
[bitgraph.ing/how](https://bitgraph.ing/how).

## Check a real receipt

Verify a real v13 production receipt offline, pinned to the published measurement. It is BitGraph #304, the ChatGPT picture in
the [Copies](https://bitgraph.ing/examples/copies) demo:

```bash
curl -O https://bitgraph.ing/evaluate/chatgpt.png -O https://bitgraph.ing/evaluate/chatgpt.png.bitgraph.json
npx @mikeargento/bitgraph-sdk verify chatgpt.png --proof chatgpt.png.bitgraph.json \
  --pcr0 adaad0bef62292d35197ae8db19e40685229f1a1e6070a7c77a148c4ada88ee66a1ca50819eebc2017c6716a49f2692f
```

```
TRUE

  These exact bytes were bound by BitGraph's published enclave image v13, as the AWS Nitro hardware attests, at 2026-11-02T06:24:05.154Z. This says where and when the bytes were bound, not when or how they were made.
```

Then edit any field of the receipt, or one byte of the file, and verify again: each change fails, for its own reason, with
exit code 2.

The whole guide, with every tamper case and its expected result: [Evaluate](https://bitgraph.ing/integrate/evaluate).

## The source receipts are checked against

Every BitGraph receipt carries an attestation signed by AWS Nitro hardware. Inside it is the PCR0 of the enclave image that made the receipt: a measurement of exactly what that enclave was running. The measurement means something because anyone can rebuild the image from its source and get the same PCR0.

This repository holds that source, and nothing else from BitGraph:

| Folder | What it is |
|---|---|
| `enclave/v15/` | The enclave image live since 2026-12-13: every record signed by Ed25519 and ML-DSA-87. PCR0 `b36972d1…75b7`. |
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
   mkdir build && tar -xzf enclave/v15/bitgraph-enclave-v15.tar.gz -C build
   cd build/bitgraph-enclave-v15
   git init -q && git add -A && git -c user.name=rebuild -c user.email=rebuild@localhost commit -qm source
   umask 0002
   bash server/commit-service/reproducible-build/build-eif.sh HEAD ../out
   cat ../out/pcr0.txt
   ```

   Run it as a user whose id is 1000. `server/commit-service/reproducible-build/PINS.md` lists every pinned input; the script checks AWS's kernel and init blobs against their pinned hashes.
4. Compare the printed PCR0 with the receipt's. If they are equal, the receipt was made by this code.

The workflow in `.github/workflows/rebuild-enclave.yml` runs the same steps on GitHub's Linux machines: in a fork, open Actions, choose "Rebuild an enclave image from its archive", pick a version, and run it. v14 was rebuilt this way from its archive on 2026-12-08 and matched. v15 was rebuilt from its archive on the production host on 2026-12-13 and matched.

**v13 does not rebuild from Alpine's live package servers any more.** Its Dockerfile pins `musl` and `musl-dev` at `1.2.5-r23`, and Alpine now serves only `1.2.5-r24`, so the build stops at the package install. The source here is exactly the source of that image; rebuilding it needs those r23 packages from a snapshot of Alpine's repositories. v14 pins `1.2.5-r24`.

## Check a receipt itself

The checker is on npm as [`@mikeargento/bitgraph-verify`](https://www.npmjs.com/package/@mikeargento/bitgraph-verify), with its source inside the package; so is the auditor for a whole bundle of receipts, [`@mikeargento/bitgraph-audit`](https://www.npmjs.com/package/@mikeargento/bitgraph-audit). It checks a receipt offline: the signatures, the AWS attestation, and that the PCR0 is one of the published ones above. Every receipt can also be checked on its page at [bitgraph.ing](https://bitgraph.ing).

## The rest of BitGraph

The website and the other tools are not in this repository. Each new enclave version is added here, with its archive and PCR0, before or when it goes live.

## License

See [LICENSE](LICENSE). Anyone may copy, build and run this code to verify BitGraph receipts and to reproduce and audit the published enclave measurements.

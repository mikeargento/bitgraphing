# bitgraph-heartbeat/1: the Roughtime clock audit

Status: draft, 2026-12-16. Changes nothing in the enclave or the receipt format (BITGRAPH-TOT-3).

## What it is

Every receipt carries the time AWS Nitro signs into its attestation. Once a minute, BitGraph checks that clock
against independent public time servers and records the check as an ordinary BitGraph, a **heartbeat**:

1. Ask at least two Roughtime servers ([RFC 10049](https://www.rfc-editor.org/rfc/rfc10049)) the time, in a chain:
   each request's nonce is made from the answer before it, so the answers prove the order they were given in.
2. Write their signed answers into one JSON file (below).
3. Bind the file's SHA-256 like any digest. Its receipt carries the AWS-attested time of the bind.

The answers existed before the bind, so the receipt's attested time can be no earlier than the readings, and it
follows them by about a second. Read side by side, every heartbeat audits AWS's clock against servers AWS does not
run, in records that cannot be edited, backdated or dropped without it showing. A doubter of any receipt's attested
time looks at the heartbeats on either side of it.

The load is fixed: one heartbeat a minute, 1,440 a day, however many receipts are made.

## The file

UTF-8 JSON, written with two-space indentation and a final newline. The receipt binds these exact bytes.

```json
{
  "format": "bitgraph-heartbeat/1",
  "note": "…",
  "after": { "epoch": "<epoch id>", "counter": "<count>", "proofHash": "<base64>" },
  "firstNonce": "<base64, 32 bytes>",
  "readings": [ { "server": "<name>", "time": "<ISO 8601, whole seconds, Z>", "radiusSeconds": 1 } ],
  "chain": [ { "server": "<name>", "publicKey": "<base64>", "rand": "<base64>", "request": "<base64>", "response": "<base64>" } ]
}
```

- `after`: the previous heartbeat's receipt: its epoch, its count, and its proof hash (the receipt's canonical
  SHA-256, as BITGRAPH-TOT-3 defines it). `null` for the first heartbeat.
- `firstNonce`: the first server's nonce. When `after` is present it is
  `H("bitgraph-heartbeat/1 after" || 0x00 || proofHash)`, where H is the first 32 bytes of SHA-512, as in Roughtime.
  The previous heartbeat's receipt holds a TOT nobody could predict, so no reading could have been asked for before
  it; and the heartbeats link one to the next. When `after` is null the nonce is random.
- `chain`: each server's long-term Ed25519 key, the exact request and response packets, and, for every link after
  the first, the 32 random bytes `rand` mixed into its nonce: `NONC = H(previous response || rand)` (RFC 10049,
  Section 8.2).
- `readings`: the same answers for people. They are trusted only where they equal the signed ones.

## Checking a heartbeat

A heartbeat is valid when all of these hold:

1. `format` is `bitgraph-heartbeat/1`, and `chain` has at least two links.
2. If `after` is present, `firstNonce` is made from it as above.
3. The first request's nonce is `firstNonce`; every later request's nonce is `H(previous response || rand)`.
4. Every response verifies against its request and the server's long-term key (RFC 10049, Section 5.4): the
   delegation signed by the long-term key; the response signed by the delegated key; the request's leaf hashed up
   the PATH to the signed ROOT; the time inside the delegation's window. (Servers still answering an earlier draft
   hash the nonce, not the whole request, into the leaf, and some sign with the context spelled "RoughTime"; both are
   accepted.)
5. Each key is one the checker trusts. BitGraph pins the operators' published keys.
6. Each `readings` entry equals the signed time and radius of its link.
7. The answers agree in order: for links i before j, `MIDP_i − RADI_i ≤ MIDP_j + RADI_j`.
8. The receipt verifies as any receipt does, with the file's bytes.

## The clock audit

With `floor = max(MIDP − RADI)` over the links, and `last` the last link's reading, the receipt's attested time `t`
(seconds) passes when:

- `t ≥ floor`: the bind did not come before the readings it binds; and
- `t ≤ last.MIDP + last.RADI + 30`: the bind followed them promptly.

The audit reports `t − last.MIDP`, how far AWS's clock sat after the last reading. A receipt between two heartbeats
of its epoch has an attested time corroborated by both.

## Where heartbeats are kept

Beside the receipts: the file at `heartbeats/<epoch, URL-safe base64>/<count, 12 digits>.json`, its receipt at the
usual `proofs/` key, both under the ledger's ten-year lock. A minute in which fewer than two servers answer is skipped,
and the gap shows.

## What it does not establish

A heartbeat bounds when receipts were made, never when their content was made. It is evidence about the clock; the
receipts' positions and signatures stand on their own as before.

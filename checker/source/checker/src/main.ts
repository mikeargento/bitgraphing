// Copyright (c) 2026 Argento Computing Inc. Licensed under the MIT License. See LICENSE.

/**
 * The offline checker: one HTML file that checks a file against its BitGraph receipt in the browser, with every network
 * request blocked by the page's own Content-Security-Policy. It runs the published verifier's verifyAttested, pinned to
 * the v16 enclave image, and shows what the receipt page at bitgraph.ing shows for the same receipt: the same checks,
 * in the same words, and the same fields, in the same groups. What needs the network is left out: the clock audit,
 * which reads the ledger, and the links out.
 *
 * It takes a file and its receipt, a BitGraphed file alone (the receipt rides at its end), or a receipt alone (every
 * check but the file's own hash).
 */
import { verifyAttested } from "../../packages/verify/src/attested.js";
import { createVerificationContext } from "../../packages/verify/src/verifier.js";
import { decodeNitroAttestation } from "../../packages/verify/src/nitro.js";
import { parseCarrier } from "../../packages/verify/src/carrier.js";
import { buildBitGraphedFileV6 } from "../../packages/verify/src/carrier5.js";
import { treeMemberOf, checkTreeMember, treeRootTextBytes } from "../../packages/verify/src/tree-member.js";

export const V16_PCR0 =
  "fe0e03e61b5967e8ff4a4dd69a48cb81287463b14fcbca8af89bc50d1418c88b8a006be4c50504b57a1370b397084aec";

type Claim = { name: string; result: "TRUE" | "FALSE" | "UNDETERMINED"; restsOn: string; detail: string };
type Row = [label: string, value: string, mono?: boolean];
type Proof = Record<string, any>;

const held: { file?: { name: string; bytes: Uint8Array }; receipt?: { name: string; proof: Proof; text: string } } = {};
const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

/* ── Formatting, as the receipt page formats ─────────────────────────────── */

const totName = (n: unknown) => (typeof n === "string" ? n.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "").slice(0, 12) : "");
const fmtNum = (n: unknown) => (n === null || n === undefined ? "?" : Number(n).toLocaleString("en-US"));
const zoned: Intl.DateTimeFormatOptions = { timeZone: "UTC", hourCycle: "h23", timeZoneName: "short" };
/** "17:57:10 UTC · 12/20/2026": UTC on a 24-hour clock, the zone named. */
const stampTz = (d: Date) => `${d.toLocaleTimeString("en-US", zoned)} · ${d.toLocaleDateString("en-US", { timeZone: "UTC" })}`;
function shortenLong(b64: string): string {
  if (b64.length <= 120) return b64;
  return `${b64.slice(0, 44)}…${b64.slice(-44)} (${Math.floor((b64.length * 3) / 4) - (b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0)} bytes)`;
}
const b64 = (u: Uint8Array) => { let s = ""; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000)); return btoa(s); };
const sha256B64 = async (u: Uint8Array) => b64(new Uint8Array(await crypto.subtle.digest("SHA-256", u.slice())));

const PCR_MEANING: Record<string, string> = {
  "1": "Linux kernel and boot",
  "2": "application",
  "3": "IAM role of the parent instance; changes if that role changes",
  "4": "ID of the parent instance; changes when the enclave runs on a different instance",
};

/* ── Taking files in ─────────────────────────────────────────────────────── */

function asReceipt(bytes: Uint8Array): Proof | null {
  if (bytes.length > 4_000_000 || bytes[0] !== 0x7b) return null;
  try {
    const p = JSON.parse(new TextDecoder().decode(bytes));
    return p && typeof p === "object" && p.commit && p.signer && p.environment ? p : null;
  } catch {
    return null;
  }
}

async function take(files: File[]) {
  for (const f of files) {
    const bytes = new Uint8Array(await f.arrayBuffer());
    const proof = asReceipt(bytes);
    if (proof) { held.receipt = { name: f.name, proof, text: new TextDecoder().decode(bytes) }; continue; }
    const parsed = parseCarrier(bytes);
    if (parsed.kind === "carrier" && parsed.payload && (parsed.payload as any).proof) {
      // A BitGraphed file: the file it wraps, and the receipt at its end.
      const proof = (parsed.payload as any).proof as Proof;
      held.file = { name: f.name.replace(/\.bitgraph(\.[^./]+)?$/i, "$1") || f.name, bytes: parsed.inner.slice() };
      held.receipt = { name: `${f.name} (carried inside)`, proof, text: JSON.stringify(proof, null, 2) };
      continue;
    }
    held.file = { name: f.name, bytes };
  }
  // Only a file so far: name it and ask for its receipt. Once a receipt is in, the result names both.
  $("names").textContent = held.file && !held.receipt ? `${held.file.name} · now add its receipt` : "";
  if (held.receipt) await run();
}

/* ── The check, as the receipt page runs it ──────────────────────────────── */

async function check(proof: Proof, bytes: Uint8Array | null) {
  const tm = treeMemberOf(proof);
  let inTree: boolean | null = null;
  if (tm) inTree = checkTreeMember(proof, bytes ? await sha256B64(bytes) : proof.artifact?.digestB64, tm);
  const forVerify = tm
    ? { ...proof, metadata: Object.fromEntries(Object.entries(proof.metadata ?? {}).filter(([k]) => k !== "bitgraph-tree-member/1")) }
    : proof;
  const r = await verifyAttested({
    proof: forVerify as never,
    ...(tm ? { bytes: treeRootTextBytes(tm) } : bytes ? { bytes } : {}),
    pcr0: [V16_PCR0],
    context: createVerificationContext(),
  });
  const claims: Claim[] = [];
  if (tm) claims.push({ name: `The ${bytes ? "file" : "hash"} is in the tree the proof binds`, result: inTree ? "TRUE" : "FALSE", restsOn: "SHA-256", detail: `file ${(tm.index + 1).toLocaleString("en-US")} of ${tm.files.toLocaleString("en-US")}: its hash walks up the tree to the root the proof binds` });
  else if (bytes) claims.push({ name: "The file is the committed bytes", result: r.valid || !/digest/.test(r.reason ?? "") ? "TRUE" : "FALSE", restsOn: "SHA-256", detail: "your file hashes to the proof's digest" });
  for (const c of r.checks) claims.push({ name: c.name, result: c.pass ? "TRUE" : "FALSE", restsOn: "the AWS Nitro attestation", detail: c.detail });
  if (r.pcr0) claims.push({ name: "The image is the v16 enclave", result: r.pcr0 === V16_PCR0 ? "TRUE" : "FALSE", restsOn: "the published v16 PCR0", detail: r.pcr0 === V16_PCR0 ? `PCR0 ${r.pcr0.slice(0, 16)}… is the v16 image (since 2026-12-19)` : `PCR0 ${r.pcr0.slice(0, 16)}… is not the v16 image` });
  const attestOk = r.checks.length > 0 && r.checks.every((c) => c.pass) && r.pcr0 === V16_PCR0;
  const twoKeys = typeof proof.signer?.mldsaSignatureB64 === "string";
  claims.push({
    name: twoKeys ? "The signatures, the Trusted Origin Token (TOT) and the two consecutive counts" : "The signature, the Trusted Origin Token (TOT) and the two consecutive counts",
    result: r.valid ? "TRUE" : attestOk ? "FALSE" : "UNDETERMINED",
    restsOn: twoKeys ? "Ed25519 and ML-DSA-87" : "Ed25519",
    detail: r.valid ? (twoKeys ? "the enclave's two keys, Ed25519 and ML-DSA-87, each signed this body and the TOT; the TOT at N and the content at N+1" : "the enclave's key signed this body, the TOT at N and the content at N+1") : (r.reason ?? "did not verify"),
  });
  const ok = r.valid && (inTree === null || inTree);
  const reading = ok
    ? `Bound by BitGraph's published enclave image v16, as the AWS Nitro hardware attests${r.attestedAtMs !== null ? `, at ${new Date(r.attestedAtMs).toISOString().replace("T", " ").slice(0, 19)} UTC` : ""}.`
    : tm && inTree === false ? "This hash is not in the tree the proof binds." : `This receipt does not check: ${r.reason ?? "it did not verify"}.`;
  return { ok, claims, reading, attestedAtMs: ok ? r.attestedAtMs : null };
}

/* ── Showing it, in the receipt page's groups ────────────────────────────── */

function el(tag: string, cls?: string, text?: string) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function group(title: string | null, rows: (Row | null)[], into: HTMLElement) {
  const real = rows.filter((r): r is Row => !!r);
  if (!real.length) return;
  const g = el("div", "group");
  if (title) g.append(el("div", "eyebrow", title));
  const dl = el("dl");
  for (const [label, value, mono] of real) {
    dl.append(el("dt", undefined, label));
    dl.append(el("dd", mono ? "mono" : undefined, value));
  }
  g.append(dl);
  into.append(g);
}

function save(bytes: Uint8Array | string, name: string, type: string) {
  const url = URL.createObjectURL(new Blob([bytes as BlobPart], { type }));
  const a = document.createElement("a");
  a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function run() {
  const receipt = held.receipt!;
  const proof = receipt.proof;
  const file = held.file ?? null;
  const out = $("result");
  out.hidden = false;
  out.textContent = "";
  out.append(el("p", "note", "Checking in your browser"));

  let res;
  try {
    res = await check(proof, file ? file.bytes : null);
  } catch (e) {
    out.textContent = "";
    out.append(el("p", "verdict bad", "✗ Not checked"), el("p", "note", `The checks could not run in this browser: ${(e as Error).message}`));
    return;
  }
  const commit = proof.commit ?? {};
  const name = totName(commit.nonceB64);
  const okCount = res.claims.filter((c) => c.result === "TRUE").length;
  const badCount = res.claims.filter((c) => c.result === "FALSE").length;
  out.textContent = "";
  $("drop").hidden = true;

  const head = el("div", "group");
  head.append(el("h2", "name", `BitGraph ${name}`));
  head.append(res.ok
    ? el("p", "verdict ok", `Valid receipt · ${okCount} checks passed in your browser`)
    : el("p", "verdict bad", `✗ Not a valid receipt · ${okCount} checks passed, ${badCount} failed`));
  if (!res.ok) head.append(el("p", "note", res.reading));
  out.append(head);
  group(null, [
    file ? ["File", file.name] : null,
    res.attestedAtMs !== null ? ["Recorded", stampTz(new Date(res.attestedAtMs))] : null,
  ], out);

  // Check it anywhere: the receipt, and the BitGraphed file when the file is in hand.
  const dl = el("div", "group");
  dl.append(el("div", "eyebrow", "Check it anywhere"));
  const acts = el("div", "actions");
  dl.append(acts);
  const rb = el("button", "link", "Download receipt") as HTMLButtonElement;
  rb.type = "button";
  rb.onclick = () => save(JSON.stringify(proof, null, 2), `bitgraph-${name || "receipt"}.json`, "application/json");
  acts.append(rb);
  if (file && res.ok && !treeMemberOf(proof)) {
    const cb = el("button", "link", "Download BitGraphed file") as HTMLButtonElement;
    cb.type = "button";
    cb.onclick = () => {
      const dot = file.name.lastIndexOf(".");
      const n = dot > 0 ? `${file.name.slice(0, dot)}.bitgraph${file.name.slice(dot)}` : `${file.name}.bitgraph`;
      save(buildBitGraphedFileV6(file.bytes, proof, null, null), n, "application/octet-stream");
    };
    acts.append(cb);
  }
  out.append(dl);

  group("The bind", [
    commit.slotCounter != null ? ["Trusted Origin Token (TOT)", String(commit.nonceB64), true] : null,
    commit.counter != null ? ["Content hash", String(proof.artifact?.digestB64), true] : null,
  ], out);
  group("Its place in line", [
    commit.counter != null ? ["Position", commit.slotCounter != null ? `${fmtNum(commit.counter)}, its TOT at ${fmtNum(commit.slotCounter)}` : fmtNum(commit.counter)] : null,
    commit.epochId ? ["Epoch", String(commit.epochId), true] : null,
    commit.prevB64 ? ["Previous BitGraph", String(commit.prevB64), true] : null,
  ], out);
  group("Signed by the hardware", [proof.environment?.measurement ? ["PCR0 (the enclave image)", String(proof.environment.measurement), true] : null], out);

  // Hardware signature and raw receipt, folded, as on the receipt page.
  const det = el("details", "group") as HTMLDetailsElement;
  det.append(el("summary", "link", "Hardware signature and raw receipt"));
  const rows: Row[] = [];
  if (proof.environment?.attestation?.format) rows.push(["Attestation", String(proof.environment.attestation.format)]);
  try {
    const d = decodeNitroAttestation(String(proof.environment?.attestation?.reportB64 ?? ""));
    if (d.doc.moduleId) rows.push(["Module", d.doc.moduleId, true]);
    if (d.doc.timestampMs !== null) rows.push(["Timestamp, signed by AWS Nitro hardware", stampTz(new Date(d.doc.timestampMs))]);
    if (d.doc.userData) rows.push(["user_data (the signed body's SHA-256)", b64(d.doc.userData), true]);
    for (const i of ["1", "2", "3", "4"]) {
      const v = d.doc.pcrs[Number(i)];
      if (v && v.replace(/0/g, "").length > 0) rows.push([`PCR${i}: ${PCR_MEANING[i]}`, v, true]);
    }
  } catch {
    rows.push(["Attestation document", "could not be decoded"]);
  }
  const signer = proof.signer ?? {};
  const slot = proof.slotAllocation ?? null;
  rows.push([signer.mldsaPublicKeyB64 ? "Ed25519 public key" : "Public key", String(signer.publicKeyB64), true]);
  rows.push([signer.mldsaSignatureB64 ? "Ed25519 signature" : "Signature", String(signer.signatureB64), true]);
  if (slot?.mldsaKeyHashB64) rows.push(["ML-DSA-87 key (SHA-256)", String(slot.mldsaKeyHashB64), true]);
  if (signer.mldsaSignatureB64) rows.push(["ML-DSA-87 signature", shortenLong(String(signer.mldsaSignatureB64)), true]);
  if (proof.proofHash) rows.push(["This BitGraph's hash", String(proof.proofHash), true]);
  group(null, rows, det);

  const checks = el("div", "group");
  checks.append(el("div", "eyebrow", `The checks · ${okCount} passed${badCount ? `, ${badCount} failed` : ""}`));
  const ul = el("ul", "checks");
  for (const c of res.claims) {
    const li = el("li", c.result === "TRUE" ? "pass" : c.result === "FALSE" ? "fail" : "open");
    li.append(el("span", "glyph", c.result === "TRUE" ? "✓" : c.result === "FALSE" ? "✗" : "?"));
    const body = el("span");
    body.append(el("span", "claim", c.name), el("span", "rests", c.result === "TRUE" ? ` · ${c.restsOn}` : c.result === "FALSE" ? " · fails" : " · not judged"));
    body.append(el("span", "detail", c.detail));
    li.append(body);
    ul.append(li);
  }
  checks.append(ul);
  det.append(checks);

  const raw = el("div", "group");
  raw.append(el("div", "eyebrow", "Raw JSON"));
  raw.append(el("pre", "raw", JSON.stringify(proof, null, 2)));
  det.append(raw);
  out.append(det);

  const end = el("div", "group end");
  if (res.ok) end.append(el("p", "note", "These exact bytes were bound at this position by the published v16 enclave, as the AWS Nitro hardware attests. This says where and when the bytes were bound, not when or how they were made."));
  const again = el("button", "link", "Check another") as HTMLButtonElement;
  again.type = "button";
  again.onclick = reset;
  end.append(again);
  out.append(end);
}

function reset() {
  delete held.file;
  delete held.receipt;
  $("names").textContent = "";
  $("drop").hidden = false;
  $("result").hidden = true;
  $("result").textContent = "";
}

window.addEventListener("DOMContentLoaded", () => {
  const drop = $("drop");
  const input = $<HTMLInputElement>("pick");
  input.addEventListener("change", () => { const fs = input.files ? Array.from(input.files) : []; input.value = ""; void take(fs); });
  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => {
    e.preventDefault();
    drop.classList.remove("over");
    if (e.dataTransfer?.files) void take(Array.from(e.dataTransfer.files));
  });
});

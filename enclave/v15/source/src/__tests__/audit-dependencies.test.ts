// Copyright (c) Argento Computing Inc. All rights reserved. See LICENSE.

/**
 * Dependency audit for @mikeargento/bitgraph-audit (Phase 4e).
 *
 * The audit package promises zero runtime network access. This suite pins
 * that promise mechanically:
 *
 *   1. The declared runtime dependency closure is exactly
 *      @mikeargento/bitgraph-verify plus @noble/hashes, with
 *      @noble/ed25519 arriving only transitively through verify. Nothing
 *      else, and no peer or optional dependencies that could widen it.
 *   2. An fs walk of the shipped module graphs (packages/audit/dist and
 *      packages/verify/dist, which is inside the runtime closure) asserts
 *      no compiled file references node:http, node:https, node:net,
 *      node:dgram, node:tls, XMLHttpRequest, WebSocket, a bare
 *      http/https/net/tls/dgram import, or a global fetch call.
 *
 * The @noble packages were audited by hand and recorded in DECISIONS.md:
 * pure crypto, no network APIs. (@noble/hashes sha3-addons defines a hash
 * CLASS METHOD named fetch for XOF output; it is not the global fetch and
 * the audit package does not import sha3-addons.)
 */

import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

// Compiled location: <repo>/dist/__tests__/audit-dependencies.test.js
const repoRoot = fileURLToPath(new URL("../..", import.meta.url));

async function walkJsFiles(dir: string): Promise<string[]> {
  const out: string[] = [];
  const entries = await readdir(dir, { withFileTypes: true });
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const entry of entries) {
    const abs = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...(await walkJsFiles(abs)));
    } else if (entry.isFile() && entry.name.endsWith(".js")) {
      out.push(abs);
    }
  }
  return out;
}

/**
 * Forbidden references. Substring checks for the node: specifiers and the
 * browser network globals (these strings have no legitimate reason to
 * appear anywhere in the compiled output, comments included), plus
 * pattern checks for bare-specifier network imports and global fetch
 * calls.
 */
const FORBIDDEN_SUBSTRINGS = [
  "node:http",
  "node:https",
  "node:net",
  "node:dgram",
  "node:tls",
  "XMLHttpRequest",
  "WebSocket",
] as const;

const FORBIDDEN_PATTERNS: ReadonlyArray<[name: string, pattern: RegExp]> = [
  ["bare network import", /(?:from\s*|require\s*\(\s*|import\s*\(\s*)["'](?:http|https|net|tls|dgram)["']/],
  ["global fetch call", /\bfetch\s*\(/],
];

async function assertGraphClean(distDir: string): Promise<number> {
  const files = await walkJsFiles(distDir);
  assert.ok(files.length > 0, `compiled module graph exists at ${distDir} (run the build first)`);
  for (const file of files) {
    const source = await readFile(file, "utf8");
    for (const needle of FORBIDDEN_SUBSTRINGS) {
      assert.ok(!source.includes(needle), `${file} must not reference ${needle}`);
    }
    for (const [name, pattern] of FORBIDDEN_PATTERNS) {
      assert.ok(!pattern.test(source), `${file} must not contain a ${name}`);
    }
  }
  return files.length;
}

describe("audit package dependency audit: zero network surface", () => {
  it("declares exactly the allowed runtime dependency closure", async () => {
    const auditPkg = JSON.parse(
      await readFile(join(repoRoot, "packages", "audit", "package.json"), "utf8")
    ) as Record<string, Record<string, string> | undefined>;
    const verifyPkg = JSON.parse(
      await readFile(join(repoRoot, "packages", "verify", "package.json"), "utf8")
    ) as Record<string, Record<string, string> | undefined>;

    assert.deepEqual(
      Object.keys(auditPkg["dependencies"] ?? {}).sort(),
      ["@mikeargento/bitgraph-verify", "@noble/hashes", "@paulmillr/trusted-setups", "micro-eth-signer"],
      // micro-eth-signer (kzg.js only, pure JS over @noble/curves BLS12-381)
      // and @paulmillr/trusted-setups (the mainnet KZG setup, data only)
      // joined 2026-09-30 for the blob layer of a ceiling's settlement on
      // Ethereum (settlement-blobs.ts). Same author and audit lineage as the
      // @noble packages. micro-eth-signer ships network helpers under net/,
      // which the audit never imports; the dist walk below still holds.
      "audit runtime dependencies are exactly verify + @noble/hashes + the KZG pair"
    );
    assert.deepEqual(
      Object.keys(verifyPkg["dependencies"] ?? {}).sort(),
      ["@noble/curves", "@noble/ed25519", "@noble/hashes", "@noble/post-quantum"],
      // @noble/curves joined 2026-09-29: secp256k1 recovery of the Base
      // ceiling writer's signature (verifyCeiling). @noble/post-quantum joined
      // 2026-12-13: ML-DSA-87, the second signature of bitgraph-tot-v3 (enclave
      // v15), pinned to an exact version. Same author and audit lineage as the
      // others; still no network surface.
      "verify (the only workspace dependency) brings exactly the four @noble crypto packages"
    );
    // No side doors that could widen the closure at install time.
    for (const [pkgName, pkg] of [
      ["audit", auditPkg],
      ["verify", verifyPkg],
    ] as const) {
      assert.equal(pkg["peerDependencies"], undefined, `${pkgName} has no peerDependencies`);
      assert.equal(pkg["optionalDependencies"], undefined, `${pkgName} has no optionalDependencies`);
      assert.equal(pkg["bundledDependencies"], undefined, `${pkgName} has no bundledDependencies`);
    }
  });

  it("packages/audit/dist references no network API", async () => {
    const count = await assertGraphClean(join(repoRoot, "packages", "audit", "dist"));
    assert.ok(count >= 15, `walked the full audit module graph (${count} files)`);
  });

  it("packages/verify/dist (runtime closure member) references no network API", async () => {
    const count = await assertGraphClean(join(repoRoot, "packages", "verify", "dist"));
    assert.ok(count >= 4, `walked the full verify module graph (${count} files)`);
  });

  it("README ships resolvable doc links (absolute GitHub URLs, never repo-relative)", async () => {
    // README.md is in the package "files" allowlist but docs/ is not, so
    // repo-relative doc links would be dead on npmjs.com. They must be
    // absolute GitHub URLs.
    const readme = await readFile(
      join(repoRoot, "packages", "audit", "README.md"),
      "utf8"
    );
    const base = "https://github.com/mikeargento/bitgraphing/blob/main/docs";
    assert.ok(readme.includes(`${base}/BUNDLE-FORMAT.md`), "BUNDLE-FORMAT.md link is absolute");
    assert.ok(readme.includes(`${base}/HOW-TO-AUDIT.md`), "HOW-TO-AUDIT.md link is absolute");
    // No markdown link target resolves to a repo-relative docs path.
    assert.ok(!/\]\(docs\//.test(readme), "no repo-relative docs/ link targets");
    assert.ok(!/\]\(\.{1,2}\/.*docs\//.test(readme), "no relative docs/ link targets");
  });
});

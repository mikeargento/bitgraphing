// Builds dist/bitgraph-check.html: the template with the checker's script inlined, nothing fetched at run time.
import { build } from "esbuild";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const VERSION = "1.0.0";
const out = await build({
  entryPoints: [join(here, "src/main.ts")],
  bundle: true, write: false, format: "iife", platform: "browser", target: "es2020", minify: true, legalComments: "none",
  alias: { "node:crypto": join(here, "src/node-crypto-stub.ts") },
  inject: [join(here, "src/buffer-global.ts")],
});
const script = out.outputFiles[0].text.replace(/<\/script/gi, "<\\/script");
const html = readFileSync(join(here, "src/template.html"), "utf8").replace("__VERSION__", VERSION).replace("__SCRIPT__", () => script);
mkdirSync(join(here, "dist"), { recursive: true });
writeFileSync(join(here, "dist/bitgraph-check.html"), html);
console.log("dist/bitgraph-check.html", Buffer.byteLength(html), "bytes, sha256", createHash("sha256").update(html).digest("hex"));

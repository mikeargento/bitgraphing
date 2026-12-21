// The verifier decodes base64 with Node's Buffer; in the browser that is the standard "buffer" package, the same one
// browser bundles supply.
import { Buffer } from "buffer";
(globalThis as { Buffer?: unknown }).Buffer ??= Buffer;

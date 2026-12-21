// The checker runs in a browser with no network. node:crypto is reached only by the verifier's passkey (WebAuthn)
// paths, which no v16 receipt carries; if one is ever reached, it fails closed.
function unavailable(): never {
  throw new Error("node:crypto is not available in the offline checker");
}
export const createHash = unavailable;
export const createVerify = unavailable;
export default { createHash, createVerify };

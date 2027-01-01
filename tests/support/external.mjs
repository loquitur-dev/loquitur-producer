// Computes, with implementations that are not the producer's, the values the producer must reproduce.
// argv: <dist dir of a loquitur-verify-ts copy> <requests.json>   -> prints a JSON array of results.
//   canon          JSON text -> RFC 8785 bytes (hex) through the TypeScript verifier's canonicalizer, or "refused"
//   sha256         hex bytes -> SHA-256 hex through node:crypto
//   signing_msg    registry entry -> the v2 signing message (hex) through the TypeScript verifier
//   subject_hash   scheme, id, salt -> the subject reference hash, written here from registry-entry.md
//   ecdsa          message hex, public key, compact signature -> verdicts of node:crypto (OpenSSL) and of the
//                  TypeScript verifier's @noble/curves implementation, both over SHA-256(message)
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [, , dist, requestsPath] = process.argv;
const api = await import(pathToFileURL(join(dist, "src", "index.js")).href);
const requests = JSON.parse(readFileSync(requestsPath, "utf8"));
const hex = (bytes) => Buffer.from(bytes).toString("hex");

// registry-entry.md section 4: P = "LOQUITUR" 00 "SUBJECT_REF" 00 "V1" 00
const PREFIX = Buffer.concat([
  Buffer.from("LOQUITUR"),
  Buffer.from([0]),
  Buffer.from("SUBJECT_REF"),
  Buffer.from([0]),
  Buffer.from("V1"),
  Buffer.from([0]),
]);
// SPKI header of an uncompressed secp256k1 point
const SPKI = Buffer.from("3056301006072a8648ce3d020106052b8104000a034200", "hex");

function run(r) {
  switch (r.op) {
    case "canon":
      try {
        return hex(api.canonicalJsonBytes(api.parseJsonStrict(r.text)));
      } catch {
        return "refused";
      }
    case "sha256":
      return createHash("sha256").update(Buffer.from(r.hex, "hex")).digest("hex");
    case "signing_msg":
      return hex(api.registryEntrySigningMessageBytes(r.entry));
    case "subject_hash": {
      // JCS of {"id", "scheme"}: keys in order (id < scheme), strings as ECMAScript JSON.stringify writes them
      const body = Buffer.from(`{"id":${JSON.stringify(r.id)},"scheme":${JSON.stringify(r.scheme)}}`, "utf8");
      return "sha256:" + createHash("sha256").update(PREFIX).update(Buffer.from(r.salt, "hex")).update(body).digest("hex");
    }
    case "ecdsa": {
      const message = Buffer.from(r.message_hex, "hex");
      let openssl = false;
      try {
        const key = createPublicKey({
          key: Buffer.concat([SPKI, Buffer.from(r.public_key_hex, "hex")]),
          format: "der",
          type: "spki",
        });
        openssl = verify("sha256", message, { key, dsaEncoding: "ieee-p1363" }, Buffer.from(r.signature_hex, "hex"));
      } catch {
        openssl = false;
      }
      const digest = createHash("sha256").update(message).digest();
      const noble = api.verifySecp256k1Sha256Digest(new Uint8Array(digest), r.signature_hex, r.public_key_hex);
      return { openssl, noble };
    }
    default:
      throw new Error("unknown op " + r.op);
  }
}
process.stdout.write(JSON.stringify(requests.map(run)));

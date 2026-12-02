// Ed25519 public keys as JWKs (RFC 8037) and their RFC 7638 thumbprints, which are
// the `kid` of every registry token. No relative imports, so the Node scripts in
// scripts/ can import this file directly.
import { base64url, calculateJwkThumbprint } from "jose";

export type Ed25519PublicJwk = { kty: "OKP"; crv: "Ed25519"; x: string };

// DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410): SEQUENCE { SEQUENCE {
// OID 1.3.101.112 }, BIT STRING (0 unused bits) } followed by the 32-byte key.
const SPKI_PREFIX = Uint8Array.from([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);
const PUBLIC_KEY_BYTES = 32;

/** Converts the SPKI DER that KMS GetPublicKey returns into a public JWK. */
export function spkiToJwk(der: Uint8Array): Ed25519PublicJwk {
  if (der.length !== SPKI_PREFIX.length + PUBLIC_KEY_BYTES || !SPKI_PREFIX.every((byte, i) => der[i] === byte)) {
    throw new Error("not an Ed25519 SubjectPublicKeyInfo");
  }
  return { kty: "OKP", crv: "Ed25519", x: base64url.encode(der.slice(SPKI_PREFIX.length)) };
}

/** Reads `{kty, crv, x}` from untrusted input, refusing anything else, including private keys. */
export function toEd25519PublicJwk(value: unknown): Ed25519PublicJwk {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("a key must be a JSON object");
  }
  const jwk = value as Record<string, unknown>;
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519") {
    throw new Error("a key must be an Ed25519 public key (kty OKP, crv Ed25519)");
  }
  if ("d" in jwk) {
    throw new Error("a key must not contain private key material");
  }
  if (typeof jwk.x !== "string" || base64url.decode(jwk.x).length !== PUBLIC_KEY_BYTES) {
    throw new Error("a key's x must be 32 bytes, base64url-encoded");
  }
  return { kty: "OKP", crv: "Ed25519", x: jwk.x };
}

/** RFC 7638 SHA-256 thumbprint, base64url: the `kid` registry tokens carry. */
export function thumbprint(jwk: Ed25519PublicJwk): Promise<string> {
  return calculateJwkThumbprint(jwk, "sha256");
}

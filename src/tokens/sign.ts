// Builds registry tokens: compact JWS with alg EdDSA, signed by an Ed25519Signer.
// The signer is AWS KMS in production (kms-signer.ts) and a WebCrypto key in tests;
// no private key ever exists as a file. Only .ts-suffixed relative imports, so scripts/
// can import it under Node's type stripping.
import { base64url } from "jose";
import { maxLifetimeSeconds } from "./lifetime.ts";

export interface Ed25519Signer {
  /** RFC 7638 thumbprint of the public key, sent as the token's `kid`. */
  readonly kid: string;
  /** Returns the 64-byte pure Ed25519 signature (RFC 8032) of `signingInput`. */
  sign(signingInput: Uint8Array): Promise<Uint8Array>;
}

export const REGISTRY_AUDIENCE = "https://registry.makeyourhero.com";

export type Grants = Record<string, ("pull" | "push")[]>;

export type MintOptions = {
  sub: string;
  aud?: string;
  ttlMinutes: number;
  repositories: Grants;
  /** Seconds since the epoch; defaults to now. */
  now?: number;
};

const encoder = new TextEncoder();

/** Signs `payload` as a compact JWS with the given protected header. */
export async function signCompactJws(
  header: Record<string, unknown>,
  payload: Uint8Array,
  sign: (signingInput: Uint8Array) => Promise<Uint8Array>,
): Promise<string> {
  const signingInput = `${base64url.encode(JSON.stringify(header))}.${base64url.encode(payload)}`;
  const signature = await sign(encoder.encode(signingInput));
  if (signature.length !== 64) {
    throw new Error(`an Ed25519 signature is 64 bytes, got ${signature.length}`);
  }
  return `${signingInput}.${base64url.encode(signature)}`;
}

/** Mints a registry token: `{alg: "EdDSA", typ: "JWT", kid}` over the registry's claims. */
export async function mintRegistryToken(signer: Ed25519Signer, options: MintOptions): Promise<string> {
  const { sub, aud = REGISTRY_AUDIENCE, ttlMinutes, repositories } = options;
  // 24 hours if any grant includes push; 30 days for pull-only machine tokens.
  const maxMinutes = maxLifetimeSeconds(repositories) / 60;
  if (!Number.isInteger(ttlMinutes) || ttlMinutes <= 0 || ttlMinutes > maxMinutes) {
    throw new Error(`ttlMinutes must be a whole number from 1 to ${maxMinutes} for these grants`);
  }
  if (sub.trim() === "") {
    throw new Error("sub must name who the token is for");
  }
  if (Object.keys(repositories).length === 0) {
    throw new Error("a token needs at least one repository grant");
  }
  const now = options.now ?? Math.floor(Date.now() / 1000);
  const claims = {
    sub,
    username: sub,
    capabilities: [],
    repositories,
    aud,
    iat: now,
    exp: now + ttlMinutes * 60,
  };
  const header = { alg: "EdDSA", typ: "JWT", kid: signer.kid };
  return signCompactJws(header, encoder.encode(JSON.stringify(claims)), (input) => signer.sign(input));
}

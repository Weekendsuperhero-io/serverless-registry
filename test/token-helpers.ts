// Registry signing keys for tests: KmsEd25519Signer, the production signer, over a fake
// KMS whose private key is a WebCrypto Ed25519 key. The fake checks every Sign call is
// what real KMS needs for JWS EdDSA: RAW message, ED25519_SHA_512, the resolved key ARN.
import { base64url } from "jose";
import { KMS_KEY_SPEC, KMS_SIGNING_ALGORITHM, KmsEd25519Signer, type KmsApi } from "../src/tokens/kms-signer.ts";
import { mintRegistryToken, signCompactJws, type Grants } from "../src/tokens/sign.ts";

export type TestKey = {
  signer: KmsEd25519Signer;
  /** The key's JWKS entry, as scripts/export-public-jwks.ts prints it. */
  entry: Record<string, string>;
};

let keyCount = 0;

export async function fakeKms(keySpec = KMS_KEY_SPEC, keyUsage = "SIGN_VERIFY"): Promise<KmsApi> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const spki = new Uint8Array((await crypto.subtle.exportKey("spki", pair.publicKey)) as ArrayBuffer);
  const arn = `arn:aws:kms:us-east-1:000000000000:key/test-${++keyCount}`;
  return {
    async getPublicKey() {
      return { KeyId: arn, PublicKey: spki, KeySpec: keySpec, KeyUsage: keyUsage };
    },
    async sign(input) {
      if (input.KeyId !== arn || input.MessageType !== "RAW" || input.SigningAlgorithm !== KMS_SIGNING_ALGORITHM) {
        throw new Error(`fake KMS: unexpected Sign request ${JSON.stringify({ ...input, Message: undefined })}`);
      }
      const signature = await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, input.Message);
      return { Signature: new Uint8Array(signature) };
    },
  };
}

export async function newTestKey(): Promise<TestKey> {
  const signer = await KmsEd25519Signer.create(await fakeKms(), "alias/registry-test");
  return { signer, entry: { ...signer.publicJwk, kid: signer.kid, alg: "EdDSA", use: "sig" } };
}

/** The JWT_REGISTRY_TOKENS_PUBLIC_KEYS value trusting exactly these keys. */
export function jwksOf(...keys: TestKey[]): string {
  return JSON.stringify({ keys: keys.map((key) => key.entry) });
}

export function mintWith(
  key: TestKey,
  options: { aud: string; repositories: Grants; ttlMinutes?: number; now?: number },
): Promise<string> {
  return mintRegistryToken(key.signer, {
    sub: "test",
    aud: options.aud,
    ttlMinutes: options.ttlMinutes ?? 30,
    repositories: options.repositories,
    now: options.now,
  });
}

/** Signs arbitrary claims under an arbitrary header, for tokens the minter refuses to make. */
export function signRaw(
  key: TestKey,
  header: Record<string, unknown>,
  claims: Record<string, unknown>,
): Promise<string> {
  return signCompactJws(header, new TextEncoder().encode(JSON.stringify(claims)), (input) => key.signer.sign(input));
}

/** Claims of an otherwise valid registry token for `aud`. */
export function claimsFor(aud: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const now = Math.floor(Date.now() / 1000);
  return {
    sub: "test",
    aud,
    iat: now,
    exp: now + 600,
    capabilities: [],
    repositories: { "*": ["pull"] },
    ...overrides,
  };
}

export const b64 = (value: unknown) => base64url.encode(JSON.stringify(value));

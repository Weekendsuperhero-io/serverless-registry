// An Ed25519Signer whose private key lives in AWS KMS and never leaves it.
//
// KmsApi mirrors the two SDK calls it needs (field names as in @aws-sdk/client-kms),
// so tests can substitute a fake backed by a WebCrypto key and the Worker bundle
// never imports the SDK: scripts/lib/aws-kms.ts adapts the real client.
import { spkiToJwk, thumbprint, type Ed25519PublicJwk } from "./ed25519-jwk.ts";
import type { Ed25519Signer } from "./sign.ts";

export const KMS_KEY_SPEC = "ECC_NIST_EDWARDS25519";
/** Pure Ed25519 (RFC 8032) over the raw message, as JWS EdDSA requires. */
export const KMS_SIGNING_ALGORITHM = "ED25519_SHA_512";
/** KMS signs a RAW message of at most 4096 bytes. */
export const KMS_MAX_RAW_MESSAGE_BYTES = 4096;

export interface KmsApi {
  getPublicKey(input: { KeyId: string }): Promise<{
    KeyId?: string;
    PublicKey?: Uint8Array;
    KeySpec?: string;
    KeyUsage?: string;
  }>;
  sign(input: {
    KeyId: string;
    Message: Uint8Array;
    MessageType: "RAW";
    SigningAlgorithm: typeof KMS_SIGNING_ALGORITHM;
  }): Promise<{ Signature?: Uint8Array }>;
}

/** Reads a KMS key's public half, refusing any key that is not an Ed25519 signing key. */
export async function kmsPublicKey(
  kms: KmsApi,
  keyId: string,
): Promise<{ jwk: Ed25519PublicJwk; kid: string; keyArn: string }> {
  const key = await kms.getPublicKey({ KeyId: keyId });
  if (key.KeySpec !== KMS_KEY_SPEC) {
    throw new Error(`KMS key ${keyId} is ${key.KeySpec ?? "of unknown spec"}, not ${KMS_KEY_SPEC}`);
  }
  if (key.KeyUsage !== "SIGN_VERIFY") {
    throw new Error(`KMS key ${keyId} has usage ${key.KeyUsage ?? "unknown"}, not SIGN_VERIFY`);
  }
  if (!key.PublicKey) {
    throw new Error(`KMS returned no public key for ${keyId}`);
  }
  const jwk = spkiToJwk(key.PublicKey);
  return { jwk, kid: await thumbprint(jwk), keyArn: key.KeyId ?? keyId };
}

// Plain fields, not constructor parameter properties: Node runs scripts/ by stripping
// types, and parameter properties are not erasable syntax.
export class KmsEd25519Signer implements Ed25519Signer {
  private readonly kms: KmsApi;
  readonly keyArn: string;
  readonly kid: string;
  readonly publicJwk: Ed25519PublicJwk;

  private constructor(kms: KmsApi, keyArn: string, kid: string, publicJwk: Ed25519PublicJwk) {
    this.kms = kms;
    this.keyArn = keyArn;
    this.kid = kid;
    this.publicJwk = publicJwk;
  }

  /** Signs with the key's ARN as resolved by KMS, so an alias cannot change between calls. */
  static async create(kms: KmsApi, keyId: string): Promise<KmsEd25519Signer> {
    const { jwk, kid, keyArn } = await kmsPublicKey(kms, keyId);
    return new KmsEd25519Signer(kms, keyArn, kid, jwk);
  }

  async sign(signingInput: Uint8Array): Promise<Uint8Array> {
    if (signingInput.length > KMS_MAX_RAW_MESSAGE_BYTES) {
      throw new Error(
        `a token's signing input is ${signingInput.length} bytes; KMS signs at most ${KMS_MAX_RAW_MESSAGE_BYTES}`,
      );
    }
    const { Signature } = await this.kms.sign({
      KeyId: this.keyArn,
      Message: signingInput,
      MessageType: "RAW",
      SigningAlgorithm: KMS_SIGNING_ALGORITHM,
    });
    if (!Signature || Signature.length !== 64) {
      throw new Error(`KMS returned a ${Signature?.length ?? 0}-byte signature; Ed25519 signatures are 64 bytes`);
    }
    return Signature;
  }
}

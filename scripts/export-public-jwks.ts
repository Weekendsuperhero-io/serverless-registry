// Prints the JWKS for JWT_REGISTRY_TOKENS_PUBLIC_KEYS from one or more KMS keys.
// List the current key and, during a rotation, the next one (docs/makeyourhero.md).
//
//   AWS_PROFILE=hero-ci node scripts/export-public-jwks.ts alias/makeyourhero-registry-tokens [more key ids...]
//
// Each key must be an ECC_NIST_EDWARDS25519 key with usage SIGN_VERIFY; anything else
// is refused. The kid is the key's RFC 7638 thumbprint, the same kid mint-token.ts sends.
import { parseArgs } from "node:util";
import { kmsPublicKey } from "../src/tokens/kms-signer.ts";
import { awsKms } from "./lib/aws-kms.ts";

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: { region: { type: "string", default: "us-east-1" } },
});

if (positionals.length === 0) {
  console.error("usage: node scripts/export-public-jwks.ts [--region us-east-1] <key id> [<key id> ...]");
  process.exit(64);
}

const kms = awsKms(values.region);
const keys = [];
for (const keyId of positionals) {
  const { jwk, kid, keyArn } = await kmsPublicKey(kms, keyId);
  console.error(`${keyArn}: kid ${kid}`);
  keys.push({ ...jwk, kid, alg: "EdDSA", use: "sig" });
}
console.log(JSON.stringify({ keys }));

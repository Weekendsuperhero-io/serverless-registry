// Mints a registry token signed by an Ed25519 key in AWS KMS: the same shape the
// WorkOS-backed token endpoint will issue (docs/makeyourhero.md). No private key
// exists outside KMS; this asks KMS to sign and verifies the result before printing.
//
//   AWS_PROFILE=hero-ci node scripts/mint-token.ts --kms-key-id alias/makeyourhero-registry-tokens \
//     --sub mac-mini-1 --ttl-minutes 60 --grant 'internal/*=pull' --grant 'base/*=pull'
//
// Prints the JWT. Clients send it as the Basic-auth password; the username is ignored.
import { parseArgs } from "node:util";
import { compactVerify, importJWK } from "jose";
import { KmsEd25519Signer } from "../src/tokens/kms-signer.ts";
import { MAX_TTL_MINUTES, mintRegistryToken, REGISTRY_AUDIENCE, type Grants } from "../src/tokens/sign.ts";
import { awsKms } from "./lib/aws-kms.ts";

const { values } = parseArgs({
  options: {
    "kms-key-id": { type: "string" },
    "region": { type: "string", default: "us-east-1" },
    "sub": { type: "string" },
    "aud": { type: "string", default: REGISTRY_AUDIENCE },
    "ttl-minutes": { type: "string", default: "60" },
    "grant": { type: "string", multiple: true, default: [] },
  },
});

function fail(message: string): never {
  console.error(message);
  process.exit(64);
}

if (!values["kms-key-id"] || !values.sub) {
  fail(
    "usage: node scripts/mint-token.ts --kms-key-id <arn|alias/...> --sub <who> " +
      "--grant 'pattern=pull[,push]' ... [--ttl-minutes 60] [--aud https://...] [--region us-east-1]",
  );
}

const ttlMinutes = Number(values["ttl-minutes"]);
if (!Number.isInteger(ttlMinutes) || ttlMinutes <= 0 || ttlMinutes > MAX_TTL_MINUTES) {
  fail(`--ttl-minutes must be a whole number of minutes from 1 to ${MAX_TTL_MINUTES} (24 hours)`);
}

const repositories: Grants = {};
for (const grant of values.grant) {
  const [pattern, actions] = grant.split("=");
  const list = (actions ?? "").split(",").filter(Boolean);
  if (!pattern || list.length === 0 || !list.every((action) => action === "pull" || action === "push")) {
    fail(`invalid --grant ${JSON.stringify(grant)}; expected pattern=pull, pattern=push or pattern=pull,push`);
  }
  repositories[pattern] = list as ("pull" | "push")[];
}
if (Object.keys(repositories).length === 0) {
  fail("at least one --grant is required");
}

const signer = await KmsEd25519Signer.create(awsKms(values.region), values["kms-key-id"]);
const token = await mintRegistryToken(signer, { sub: values.sub, aud: values.aud, ttlMinutes, repositories });

// Never print a token this key would not verify.
const { protectedHeader } = await compactVerify(token, await importJWK(signer.publicJwk, "EdDSA"), {
  algorithms: ["EdDSA"],
});
if (protectedHeader.kid !== signer.kid) {
  fail("the minted token does not name the signing key's kid");
}
console.error(`signed by ${signer.keyArn} (kid ${signer.kid}), valid ${ttlMinutes} minutes`);
console.log(token);

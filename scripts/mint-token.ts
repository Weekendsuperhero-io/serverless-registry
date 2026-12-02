// Mints a registry token signed by an Ed25519 key in AWS KMS: the same shape the
// WorkOS-backed token endpoint will issue (docs/makeyourhero.md). No private key
// exists outside KMS; this asks KMS to sign and verifies the result before printing.
//
//   AWS_PROFILE=hero-ci node scripts/mint-token.ts --kms-key-id alias/hero-registry-signing \
//     --sub admin --ttl-minutes 60 --grant 'internal/*=pull,push'
//
// A runner Mac's machine token is pull-only and may live up to 30 days:
//
//   AWS_PROFILE=hero-ci node scripts/mint-token.ts --kms-key-id alias/hero-registry-signing \
//     --sub mac-mini-1 --ttl-days 30 --grant 'internal/*=pull' --grant 'base/*=pull'
//
// Any grant with push caps the token at 24 hours; the Worker enforces the same ceilings.
//
// Prints the JWT. Clients send it as the Basic-auth password; the username is ignored.
import { parseArgs } from "node:util";
import { compactVerify, importJWK } from "jose";
import { KmsEd25519Signer } from "../src/tokens/kms-signer.ts";
import { grantsArePullOnly, maxLifetimeSeconds } from "../src/tokens/lifetime.ts";
import { mintRegistryToken, REGISTRY_AUDIENCE, type Grants } from "../src/tokens/sign.ts";
import { awsKms } from "./lib/aws-kms.ts";

const { values } = parseArgs({
  options: {
    "kms-key-id": { type: "string" },
    "region": { type: "string", default: "us-east-1" },
    "sub": { type: "string" },
    "aud": { type: "string", default: REGISTRY_AUDIENCE },
    "ttl-minutes": { type: "string" },
    "ttl-days": { type: "string" },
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
      "--grant 'pattern=pull[,push]' ... [--ttl-minutes 60 | --ttl-days 30] [--aud https://...] [--region us-east-1]",
  );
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

if (values["ttl-minutes"] !== undefined && values["ttl-days"] !== undefined) {
  fail("give --ttl-minutes or --ttl-days, not both");
}
let ttlMinutes = 60;
if (values["ttl-days"] !== undefined) {
  const days = Number(values["ttl-days"]);
  if (!grantsArePullOnly(repositories)) {
    fail("--ttl-days is for pull-only machine tokens; a token that grants push lives at most 24 hours (--ttl-minutes)");
  }
  if (!Number.isInteger(days) || days <= 0 || days > 30) {
    fail("--ttl-days must be a whole number of days from 1 to 30");
  }
  ttlMinutes = days * 24 * 60;
} else if (values["ttl-minutes"] !== undefined) {
  ttlMinutes = Number(values["ttl-minutes"]);
}
const maxMinutes = maxLifetimeSeconds(repositories) / 60;
if (!Number.isInteger(ttlMinutes) || ttlMinutes <= 0 || ttlMinutes > maxMinutes) {
  fail(
    `the token's lifetime must be 1 to ${maxMinutes} minutes for these grants (24 hours with push, 30 days pull-only)`,
  );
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

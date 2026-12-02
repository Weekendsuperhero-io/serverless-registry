// Mints a registry token with per-repository grants, the same shape the WorkOS-backed
// token endpoint will issue (docs/makeyourhero.md).
//
//   node scripts/mint-token.ts --key <private-key-file> --sub <who> \
//     [--aud https://registry.makeyourhero.com] [--ttl-minutes 60] \
//     --grant 'recipes/*=pull' --grant 'internal/*=pull,push'
//
// Prints the JWT. Clients send it as the Basic-auth password; the username is ignored.
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import jwt from "@tsndr/cloudflare-worker-jwt";

const { values } = parseArgs({
  options: {
    "key": { type: "string" },
    "sub": { type: "string" },
    "aud": { type: "string", default: "https://registry.makeyourhero.com" },
    "ttl-minutes": { type: "string", default: "60" },
    "grant": { type: "string", multiple: true, default: [] },
  },
});

function fail(message: string): never {
  console.error(message);
  process.exit(64);
}

if (!values.key || !values.sub) {
  fail("usage: node scripts/mint-token.ts --key <file> --sub <who> --grant 'pattern=pull[,push]' ...");
}
const ttl = Number(values["ttl-minutes"]);
if (!Number.isInteger(ttl) || ttl <= 0 || ttl > 60 * 24 * 30) {
  fail("--ttl-minutes must be a whole number of minutes, at most 30 days");
}

const repositories: Record<string, string[]> = {};
for (const grant of values.grant) {
  const [pattern, actions] = grant.split("=");
  const list = (actions ?? "").split(",").filter(Boolean);
  if (!pattern || list.length === 0 || !list.every((action) => action === "pull" || action === "push")) {
    fail(`invalid --grant ${JSON.stringify(grant)}; expected pattern=pull, pattern=push or pattern=pull,push`);
  }
  repositories[pattern] = list;
}
if (Object.keys(repositories).length === 0) {
  fail("at least one --grant is required");
}

const privateKey = JSON.parse(atob(readFileSync(values.key, "utf8").trim()));
const now = Math.floor(Date.now() / 1000);
const token = await jwt.sign(
  {
    sub: values.sub,
    username: values.sub,
    capabilities: [],
    repositories,
    iat: now,
    exp: now + ttl * 60,
    aud: values.aud,
  },
  privateKey,
  { algorithm: "ES256" },
);
console.log(token);

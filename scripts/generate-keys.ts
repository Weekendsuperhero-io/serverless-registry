// Generates the ES256 key pair registry tokens are signed with.
//
//   node scripts/generate-keys.ts <private-key-file>
//
// Writes the private key (base64 of its JWK) to <private-key-file> with mode 0600 and
// prints the public key, the value for JWT_REGISTRY_TOKENS_PUBLIC_KEY.
import { writeFileSync } from "node:fs";

const [privateKeyFile] = process.argv.slice(2);
if (!privateKeyFile) {
  console.error("usage: node scripts/generate-keys.ts <private-key-file>");
  process.exit(64);
}

const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
  "sign",
  "verify",
])) as CryptoKeyPair;
const encode = async (key: CryptoKey) => btoa(JSON.stringify(await crypto.subtle.exportKey("jwk", key)));

writeFileSync(privateKeyFile, `${await encode(pair.privateKey)}\n`, { mode: 0o600, flag: "wx" });
console.log(await encode(pair.publicKey));

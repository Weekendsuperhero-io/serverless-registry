import { describe, expect, test } from "vitest";
import { base64url, SignJWT } from "jose";
import { spkiToJwk, thumbprint } from "../src/tokens/ed25519-jwk";
import { KmsEd25519Signer } from "../src/tokens/kms-signer";
import { mintRegistryToken, signCompactJws } from "../src/tokens/sign";
import { call, host, scopedEnv } from "./scoped-helpers";
import { b64, claimsFor, fakeKms, jwksOf, mintWith, newTestKey, signRaw, type TestKey } from "./token-helpers";

const aud = `https://${host}`;

/** GET /v2/ with `token`, against a registry trusting `jwks`: 200 if the token is accepted, 401 if not. */
async function statusWith(token: string, jwks: string): Promise<number> {
  const res = await call("GET", "/v2/", token, null, {}, await scopedEnv({ JWT_REGISTRY_TOKENS_PUBLIC_KEYS: jwks }));
  return res.status;
}

const header = (key: TestKey, extra: Record<string, unknown> = {}) => ({
  alg: "EdDSA",
  typ: "JWT",
  kid: key.signer.kid,
  ...extra,
});

// RFC 8037 Appendix A: the example Ed25519 key, its thumbprint and a signed JWS.
const rfc8037 = {
  d: "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
  x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
  thumbprint: "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
  jws:
    "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc." +
    "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg",
};

describe("Ed25519 keys and signatures (RFC 8037 test vectors)", () => {
  test("SPKI DER converts to the RFC 8037 JWK, whose thumbprint is the RFC's", async () => {
    const prefix = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    const der = Uint8Array.from([...prefix, ...base64url.decode(rfc8037.x)]);
    const jwk = spkiToJwk(der);
    expect(jwk).toEqual({ kty: "OKP", crv: "Ed25519", x: rfc8037.x });
    expect(await thumbprint(jwk)).toBe(rfc8037.thumbprint);
  });

  test("SPKI DER that is not Ed25519 is refused", () => {
    expect(() => spkiToJwk(new Uint8Array(44))).toThrow();
    expect(() => spkiToJwk(new Uint8Array(91))).toThrow();
  });

  test("compact JWS signing reproduces the RFC 8037 A.4 example byte for byte", async () => {
    const privateKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", d: rfc8037.d, x: rfc8037.x },
      { name: "Ed25519" },
      false,
      ["sign"],
    );
    const jws = await signCompactJws(
      { alg: "EdDSA" },
      new TextEncoder().encode("Example of Ed25519 signing"),
      async (input) => new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, input)),
    );
    expect(jws).toBe(rfc8037.jws);
  });
});

describe("minting through KMS", () => {
  test("a token minted through the KMS signer is accepted, with its kid set to the key's thumbprint", async () => {
    const key = await newTestKey();
    expect(key.signer.kid).toBe(await thumbprint(key.signer.publicJwk));
    const token = await mintWith(key, { aud, repositories: { "*": ["pull"] } });
    expect(JSON.parse(new TextDecoder().decode(base64url.decode(token.split(".")[0])))).toEqual(header(key));
    expect(await statusWith(token, jwksOf(key))).toBe(200);
  });

  test("a KMS key that is not an Ed25519 signing key is refused", async () => {
    await expect(KmsEd25519Signer.create(await fakeKms("ECC_NIST_P256"), "k")).rejects.toThrow(/ECC_NIST_EDWARDS25519/);
    await expect(KmsEd25519Signer.create(await fakeKms(undefined, "ENCRYPT_DECRYPT"), "k")).rejects.toThrow(
      /SIGN_VERIFY/,
    );
  });

  test("the minter caps a pushing token's lifetime at 24 hours and needs a grant", async () => {
    const { signer } = await newTestKey();
    const base = { sub: "s", aud, repositories: { "*": ["pull" as const, "push" as const] } };
    await expect(mintRegistryToken(signer, { ...base, ttlMinutes: 24 * 60 + 1 })).rejects.toThrow();
    await expect(mintRegistryToken(signer, { ...base, ttlMinutes: 0 })).rejects.toThrow();
    await expect(mintRegistryToken(signer, { ...base, ttlMinutes: 60, repositories: {} })).rejects.toThrow();
  });
});

describe("tokens the registry refuses", async () => {
  const key = await newTestKey();
  const jwks = jwksOf(key);
  const valid = () => signRaw(key, header(key), claimsFor(aud));

  test("control: the same claims, properly signed, are accepted, under either alg name", async () => {
    expect(await statusWith(await valid(), jwks)).toBe(200);
    expect(await statusWith(await signRaw(key, header(key, { alg: "Ed25519" }), claimsFor(aud)), jwks)).toBe(200);
  });

  test("alg none", async () => {
    const token = `${b64({ alg: "none", typ: "JWT", kid: key.signer.kid })}.${b64(claimsFor(aud))}.`;
    expect(await statusWith(token, jwks)).toBe(401);
  });

  test("HS256 keyed with the trusted public key's bytes", async () => {
    const secret = await crypto.subtle.importKey(
      "raw",
      base64url.decode(key.signer.publicJwk.x),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const token = await new SignJWT(claimsFor(aud))
      .setProtectedHeader({ alg: "HS256", typ: "JWT", kid: key.signer.kid })
      .sign(secret);
    expect(await statusWith(token, jwks)).toBe(401);
  });

  test("ES256 and RS256, naming the trusted kid", async () => {
    const ec = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const rsa = (await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      false,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    for (const [alg, privateKey] of [
      ["ES256", ec.privateKey],
      ["RS256", rsa.privateKey],
    ] as const) {
      const token = await new SignJWT(claimsFor(aud))
        .setProtectedHeader({ alg, typ: "JWT", kid: key.signer.kid })
        .sign(privateKey);
      expect(await statusWith(token, jwks), alg).toBe(401);
    }
  });

  test("no kid, or a kid this registry does not trust", async () => {
    expect(await statusWith(await signRaw(key, { alg: "EdDSA", typ: "JWT" }, claimsFor(aud)), jwks)).toBe(401);
    const stranger = await newTestKey();
    expect(await statusWith(await mintWith(stranger, { aud, repositories: { "*": ["pull"] } }), jwks)).toBe(401);
  });

  test("a key carried in the token's own header is never trusted", async () => {
    const attacker = await newTestKey();
    // Signed by the attacker, naming the trusted kid and offering the attacker's key.
    const forged = await signRaw(attacker, header(key, { jwk: attacker.entry }), claimsFor(aud));
    expect(await statusWith(forged, jwks)).toBe(401);
    // Even a correctly signed token is refused once its header tries to choose a key.
    for (const extra of [{ jwk: key.entry }, { jku: "https://attacker.example/jwks" }, { x5u: "https://x.example" }]) {
      expect(await statusWith(await signRaw(key, header(key, extra), claimsFor(aud)), jwks)).toBe(401);
    }
  });

  test("expired, or without exp", async () => {
    const now = Math.floor(Date.now() / 1000);
    const expired = await signRaw(key, header(key), claimsFor(aud, { iat: now - 600, exp: now - 120 }));
    expect(await statusWith(expired, jwks)).toBe(401);
    const noExp = await signRaw(key, header(key), claimsFor(aud, { exp: undefined }));
    expect(await statusWith(noExp, jwks)).toBe(401);
  });

  test("minted for another registry", async () => {
    const token = await signRaw(key, header(key), claimsFor("https://registry.other.example"));
    expect(await statusWith(token, jwks)).toBe(401);
  });

  test("a tampered payload or signature", async () => {
    const [head, , signature] = (await valid()).split(".");
    const widened = b64(claimsFor(aud, { repositories: { "*": ["pull", "push"] } }));
    expect(await statusWith(`${head}.${widened}.${signature}`, jwks)).toBe(401);

    const [h, payload, s] = (await valid()).split(".");
    const bytes = base64url.decode(s);
    bytes[0] ^= 0x01;
    expect(await statusWith(`${h}.${payload}.${base64url.encode(bytes)}`, jwks)).toBe(401);
  });

  test("not a JWT at all", async () => {
    expect(await statusWith("not-a-token", jwks)).toBe(401);
    expect(await statusWith(await signRaw(key, header(key, { typ: "at+jwt" }), claimsFor(aud)), jwks)).toBe(401);
  });
});

describe("key rotation by kid", () => {
  test("tokens from either listed key are accepted; dropping a key rejects its tokens", async () => {
    const [current, next] = [await newTestKey(), await newTestKey()];
    const fromCurrent = await mintWith(current, { aud, repositories: { "*": ["pull"] } });
    const fromNext = await mintWith(next, { aud, repositories: { "*": ["pull"] } });

    const both = jwksOf(current, next);
    expect(await statusWith(fromCurrent, both)).toBe(200);
    expect(await statusWith(fromNext, both)).toBe(200);

    const afterRotation = jwksOf(next);
    expect(await statusWith(fromCurrent, afterRotation)).toBe(401);
    expect(await statusWith(fromNext, afterRotation)).toBe(200);
  });
});

describe("fail safe key configuration", async () => {
  const key = await newTestKey();
  const token = await mintWith(key, { aud, repositories: { "*": ["pull"] } });

  test("with no keys every token is refused, and USERNAME/PASSWORD are not a fallback", async () => {
    const env = await scopedEnv({ JWT_REGISTRY_TOKENS_PUBLIC_KEYS: '{"keys":[]}', USERNAME: "u", PASSWORD: "p" });
    expect((await call("GET", "/v2/", token, null, {}, env)).status).toBe(401);
    const basic = new Request(`https://${host}/v2/`, { headers: { Authorization: `Basic ${btoa("u:p")}` } });
    const { default: worker } = await import("../index");
    expect((await worker.fetch(basic, env)).status).toBe(401);
  });

  test("a malformed key list refuses every token", async () => {
    const withPrivate = JSON.stringify({ keys: [{ ...key.entry, d: "AAAA" }] });
    const wrongKid = JSON.stringify({ keys: [{ ...key.entry, kid: "my-key" }] });
    const p256 = JSON.stringify({ keys: [{ kty: "EC", crv: "P-256", x: "AA", y: "AA", kid: key.signer.kid }] });
    for (const jwks of ["not json", "{}", withPrivate, wrongKid, p256]) {
      expect(await statusWith(token, jwks), jwks).toBe(401);
    }
  });
});

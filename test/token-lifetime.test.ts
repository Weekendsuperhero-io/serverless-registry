import { describe, expect, test } from "vitest";
import { MAX_PULL_ONLY_TOKEN_SECONDS, MAX_PUSH_TOKEN_SECONDS } from "../src/tokens/lifetime";
import type { Grants } from "../src/tokens/sign";
import { call, host, scopedEnv } from "./scoped-helpers";
import { claimsFor, jwksOf, mintWith, newTestKey, signRaw } from "./token-helpers";

const aud = `https://${host}`;
const key = newTestKey();
const pullOnly: Grants = { "internal/*": ["pull"], "base/*": ["pull"] };
const withPush: Grants = { "internal/*": ["pull", "push"] };

/** A token signed by the trusted key with the given iat/exp and grants (bypassing the minter's own checks). */
async function tokenLiving(seconds: number, repositories: object, extra: Record<string, unknown> = {}) {
  const signingKey = await key;
  const now = Math.floor(Date.now() / 1000);
  const claims = claimsFor(aud, { iat: now, exp: now + seconds, repositories, ...extra });
  return signRaw(signingKey, { alg: "EdDSA", typ: "JWT", kid: signingKey.signer.kid }, claims);
}

/** GET /v2/ against a registry that trusts this file's key: true when the token is accepted. */
async function accepted(token: string): Promise<boolean> {
  const bindings = await scopedEnv({ JWT_REGISTRY_TOKENS_PUBLIC_KEYS: jwksOf(await key) });
  return (await call("GET", "/v2/", token, null, {}, bindings)).status === 200;
}

describe("machine tokens: the minter's lifetime ceiling", () => {
  test("a pull-only token may live 30 days, not a minute more", async () => {
    const signingKey = await key;
    const days30 = MAX_PULL_ONLY_TOKEN_SECONDS / 60;
    await expect(
      mintWith(signingKey, { aud, repositories: { ...pullOnly }, ttlMinutes: days30 }),
    ).resolves.toBeTruthy();
    await expect(
      mintWith(signingKey, { aud, repositories: { ...pullOnly }, ttlMinutes: days30 + 1 }),
    ).rejects.toThrow();
  });

  test("a token that grants push may live 24 hours, not a minute more", async () => {
    const signingKey = await key;
    const day = MAX_PUSH_TOKEN_SECONDS / 60;
    await expect(mintWith(signingKey, { aud, repositories: { ...withPush }, ttlMinutes: day })).resolves.toBeTruthy();
    await expect(mintWith(signingKey, { aud, repositories: { ...withPush }, ttlMinutes: day + 1 })).rejects.toThrow();
  });
});

describe("machine tokens: the Worker enforces the same ceiling", () => {
  test("pull-only: 30 days is accepted, 30 days and a second is refused", async () => {
    expect(await accepted(await tokenLiving(MAX_PULL_ONLY_TOKEN_SECONDS, pullOnly))).toBe(true);
    expect(await accepted(await tokenLiving(MAX_PULL_ONLY_TOKEN_SECONDS + 1, pullOnly))).toBe(false);
  });

  test("with push anywhere: 24 hours is accepted, a second more is refused", async () => {
    expect(await accepted(await tokenLiving(MAX_PUSH_TOKEN_SECONDS, withPush))).toBe(true);
    expect(await accepted(await tokenLiving(MAX_PUSH_TOKEN_SECONDS + 1, withPush))).toBe(false);
    const mixed: Grants = { "base/*": ["pull"], "recipes/*": ["pull", "push"] };
    expect(await accepted(await tokenLiving(MAX_PUSH_TOKEN_SECONDS + 1, mixed))).toBe(false);
  });

  test("a token without iat, or with iat in the future, is refused", async () => {
    expect(await accepted(await tokenLiving(600, pullOnly, { iat: undefined }))).toBe(false);
    const future = Math.floor(Date.now() / 1000) + 3600;
    expect(await accepted(await tokenLiving(600, pullOnly, { iat: future, exp: future + 600 }))).toBe(false);
  });
});

import { describe, expect, test } from "vitest";
import { base64url, generateKeyPair, SignJWT } from "jose";
import { capWorkosGrants } from "../src/workos";
import { mint, pushManifest } from "./scoped-helpers";
import { claimsFor, newTestKey, signRaw } from "./token-helpers";
import { clientId, issuer, send, workosEnv, workosToken } from "./workos-helpers";

const accepted = async (token: string, overrides = {}, scheme: "Basic" | "Bearer" = "Basic") =>
  (await send("GET", "/v2/", token, await workosEnv(overrides), scheme)).status === 200;

describe("WorkOS logins", () => {
  test("a user's access token is a login, as Basic or as Bearer", async () => {
    expect(await accepted(await workosToken())).toBe(true);
    expect(await accepted(await workosToken(), {}, "Bearer")).toBe(true);
  });

  test("a user pulls a recipe their permission grants, and nothing else", async () => {
    const admin = await mint({ "*": ["pull", "push"] });
    expect((await pushManifest("recipes/xcode", "latest", admin)).res.status).toBe(201);
    expect((await pushManifest("internal/macos", "latest", admin)).res.status).toBe(201);
    expect((await pushManifest("base/macos", "latest", admin)).res.status).toBe(201);

    const env = await workosEnv();
    const user = await workosToken();
    expect((await send("GET", "/v2/recipes/xcode/manifests/latest", user, env)).status).toBe(200);
    expect((await send("GET", "/v2/base/macos/manifests/latest", user, env)).status).toBe(403);
    expect((await send("GET", "/v2/internal/macos/manifests/latest", user, env)).status).toBe(403);
  });

  test("the ceiling holds whatever the mapping says: no push, no internal/, no '*'", async () => {
    const admin = await mint({ "*": ["pull", "push"] });
    expect((await pushManifest("internal/macos", "latest", admin)).res.status).toBe(201);
    // Even with internal listed as a WorkOS namespace.
    const env = await workosEnv({ WORKOS_NAMESPACES: "base,recipes,internal" });
    const user = await workosToken({ permissions: ["registry:everything"] });
    expect((await send("GET", "/v2/internal/macos/manifests/latest", user, env)).status).toBe(403);
    expect((await send("POST", "/v2/recipes/new/blobs/uploads/", user, env)).status).toBe(403);
    expect(capWorkosGrants({ "*": ["pull"], "internal/*": ["pull"], "recipes": ["pull"] }, ["recipes"])).toEqual({});
    expect(capWorkosGrants({ "recipes/*": ["pull", "push"] }, ["recipes"])).toEqual({ "recipes/*": ["pull"] });
  });

  test("unknown permissions, including prototype names, grant nothing", async () => {
    const admin = await mint({ "*": ["pull", "push"] });
    expect((await pushManifest("recipes/xcode", "latest", admin)).res.status).toBe(201);
    const user = await workosToken({ permissions: ["registry:unknown", "__proto__", "constructor"] });
    expect((await send("GET", "/v2/recipes/xcode/manifests/latest", user, await workosEnv())).status).toBe(403);
  });

  test("tokens for another client, from another issuer, or expired are refused", async () => {
    expect(await accepted(await workosToken({ client_id: "client_OTHER" }))).toBe(false);
    expect(await accepted(await workosToken({ client_id: undefined }))).toBe(false);
    expect(await accepted(await workosToken({ iss: "https://api.workos.com/user_management/client_OTHER" }))).toBe(
      false,
    );
    const past = Math.floor(Date.now() / 1000) - 120;
    expect(await accepted(await workosToken({ exp: past }))).toBe(false);
  });

  test("tokens claiming WorkOS's issuer with any other algorithm are refused", async () => {
    const claims = { iss: issuer, sub: "user_test", client_id: clientId, exp: Math.floor(Date.now() / 1000) + 300 };
    const es = await generateKeyPair("ES256");
    expect(await accepted(await new SignJWT(claims).setProtectedHeader({ alg: "ES256" }).sign(es.privateKey))).toBe(
      false,
    );
    const hs = new TextEncoder().encode("a-shared-secret-of-thirty-two-bytes!");
    expect(await accepted(await new SignJWT(claims).setProtectedHeader({ alg: "HS256" }).sign(hs))).toBe(false);
    const none = `${base64url.encode(JSON.stringify({ alg: "none" }))}.${base64url.encode(JSON.stringify(claims))}.`;
    expect(await accepted(none)).toBe(false);
    // Signed by the registry's own trusted Ed25519 key, but claiming WorkOS's issuer.
    const key = await newTestKey();
    const eddsa = await signRaw(
      key,
      { alg: "EdDSA", typ: "JWT", kid: key.signer.kid },
      { ...claimsFor("x"), ...claims },
    );
    expect(await accepted(eddsa)).toBe(false);
  });

  test("a token that tries to choose its own key is refused, even when properly signed", async () => {
    const injected = await workosToken({}, { jwk: { kty: "RSA", n: "AQAB", e: "AQAB" } });
    expect(await accepted(injected)).toBe(false);
    expect(await accepted(await workosToken({}, { jku: "https://attacker.example/jwks" }))).toBe(false);
  });

  test("logins are off without WORKOS_CLIENT_ID, and limited to allowed organizations", async () => {
    expect(await accepted(await workosToken(), { WORKOS_CLIENT_ID: "" })).toBe(false);
    expect(await accepted(await workosToken(), { WORKOS_ALLOWED_ORG_IDS: "org_other" })).toBe(false);
    expect(await accepted(await workosToken(), { WORKOS_ALLOWED_ORG_IDS: "org_other, org_test" })).toBe(true);
    expect(await accepted(await workosToken({ org_id: undefined }), { WORKOS_ALLOWED_ORG_IDS: "org_test" })).toBe(
      false,
    );
  });

  test("a malformed permission mapping refuses WorkOS logins", async () => {
    expect(await accepted(await workosToken(), { REGISTRY_WORKOS_PERMISSION_GRANTS: "[1]" })).toBe(false);
    expect(await accepted(await workosToken(), { REGISTRY_WORKOS_PERMISSION_GRANTS: '{"p":{"x":["fly"]}}' })).toBe(
      false,
    );
  });

  test("registry tokens still work beside WorkOS logins", async () => {
    const env = await workosEnv();
    expect((await send("GET", "/v2/", await mint({ "base/*": ["pull"] }), env)).status).toBe(200);
    expect((await send("GET", "/v2/", await mint({ "base/*": ["pull"] }), env, "Bearer")).status).toBe(200);
  });
});

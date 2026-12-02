// A stand-in for WorkOS AuthKit: an RS256 key served from memory as the client's JWKS,
// and access tokens shaped like AuthKit's (iss, sub, sid, client_id, org_id, permissions).
import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT, type JWTPayload } from "jose";
import worker, { type Env } from "../index";
import { overrideWorkosKeySet } from "../src/workos";
import { host, scopedEnv } from "./scoped-helpers";

export const clientId = "client_TEST01";
export const issuer = `https://api.workos.com/user_management/${clientId}`;
const jwksUrl = `https://api.workos.com/sso/jwks/${clientId}`;

export const mapping = {
  "registry:recipes:pull": { "recipes/*": ["pull"] },
  "registry:base:pull": { "base/*": ["pull"] },
  // What a careless mapping might say; the ceiling must strip all of it but recipes pull.
  "registry:everything": { "*": ["pull", "push"], "internal/*": ["pull", "push"], "recipes/*": ["push"] },
};

const workosKey = (async () => {
  const { privateKey, publicKey } = await generateKeyPair("RS256", { extractable: true });
  const jwk = { ...(await exportJWK(publicKey)), kid: "sso_oidc_key_pair_test", alg: "RS256", use: "sig" };
  overrideWorkosKeySet(jwksUrl, createLocalJWKSet({ keys: [jwk] }));
  return { privateKey, jwk };
})();

export async function workosEnv(overrides: Partial<Env> = {}): Promise<Env> {
  await workosKey;
  return scopedEnv({
    WORKOS_CLIENT_ID: clientId,
    REGISTRY_WORKOS_PERMISSION_GRANTS: JSON.stringify(mapping),
    ...overrides,
  });
}

/** An AuthKit-shaped access token signed by the WorkOS stand-in. */
export async function workosToken(claims: JWTPayload = {}, header: Record<string, unknown> = {}): Promise<string> {
  const { privateKey } = await workosKey;
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({
    sid: "session_test",
    client_id: clientId,
    org_id: "org_test",
    role: "member",
    permissions: ["registry:recipes:pull"],
    ...claims,
  })
    .setProtectedHeader({ alg: "RS256", kid: "sso_oidc_key_pair_test", ...header })
    .setIssuer(String(claims.iss ?? issuer))
    .setSubject("user_test")
    .setIssuedAt(now)
    .setExpirationTime(typeof claims.exp === "number" ? claims.exp : now + 300)
    .sign(privateKey);
}

/** Sends `token` as `Authorization: <scheme> …` (Basic puts it in the password). */
export async function send(
  method: string,
  path: string,
  token: string,
  bindings: Env,
  scheme: "Basic" | "Bearer" = "Basic",
): Promise<Response> {
  const authorization = scheme === "Bearer" ? `Bearer ${token}` : `Basic ${btoa(`user:${token}`)}`;
  const request = new Request(`https://${host}${path}`, { method, headers: { Authorization: authorization } });
  const ctx = createExecutionContext();
  const res = (await worker.fetch(request, bindings, ctx)) as Response;
  await waitOnExecutionContext(ctx);
  return res;
}

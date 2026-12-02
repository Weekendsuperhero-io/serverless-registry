import { createRemoteJWKSet, decodeProtectedHeader, jwtVerify, type JWTVerifyGetKey } from "jose";
import type { Env } from "..";
import type { AuthenticatorCheckCredentialsResponse } from "./auth";
import { defaultInternalNamespaces } from "./namespaces";
import { parseRepositoryGrants, type RepositoryGrants } from "./scopes";
import { CLOCK_TOLERANCE_SECONDS, KEY_SELECTING_HEADERS } from "./token";

/**
 * WorkOS AuthKit access tokens as registry logins for end users: no registry token is
 * minted for them. Confirmed 2026-12-02 against WorkOS's discovery document
 * (https://api.workos.com/user_management/<clientId>/.well-known/openid-configuration):
 * issuer https://api.workos.com/user_management/<clientId>, jwks_uri
 * https://api.workos.com/sso/jwks/<clientId>, RSA keys with alg RS256.
 */
export const WORKOS_ALGORITHMS = ["RS256"];
export const defaultWorkosNamespaces = "base,recipes";

export type WorkosConfig = {
  clientId: string;
  issuer: string;
  jwksUrl: string;
  grantsByPermission: Record<string, RepositoryGrants>;
  /** Namespaces a WorkOS login may ever reach; internal namespaces are always removed. */
  namespaces: string[];
  /** Organizations allowed to log in; empty allows any. */
  allowedOrgIds: string[];
};

const list = (raw: string | undefined, fallback = "") =>
  (raw ?? fallback)
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry !== "");

/** Undefined when WorkOS logins are off (no WORKOS_CLIENT_ID); throws on a malformed grants mapping. */
export function workosConfigFromEnv(env: Env): WorkosConfig | undefined {
  const clientId = env.WORKOS_CLIENT_ID?.trim();
  if (!clientId) {
    return undefined;
  }
  const mapping: unknown = JSON.parse(env.REGISTRY_WORKOS_PERMISSION_GRANTS || "{}");
  if (mapping === null || typeof mapping !== "object" || Array.isArray(mapping)) {
    throw new Error("REGISTRY_WORKOS_PERMISSION_GRANTS must be a JSON object: permission -> grants");
  }
  const grantsByPermission: Record<string, RepositoryGrants> = {};
  for (const [permission, grants] of Object.entries(mapping)) {
    const parsed = parseRepositoryGrants(grants);
    if (parsed === undefined) {
      throw new Error(`REGISTRY_WORKOS_PERMISSION_GRANTS[${JSON.stringify(permission)}] is not a valid grants object`);
    }
    grantsByPermission[permission] = parsed;
  }
  const internal = new Set(list(env.INTERNAL_NAMESPACES, defaultInternalNamespaces));
  return {
    clientId,
    issuer: env.WORKOS_ISSUER?.trim() || `https://api.workos.com/user_management/${clientId}`,
    jwksUrl: env.WORKOS_JWKS_URL?.trim() || `https://api.workos.com/sso/jwks/${clientId}`,
    grantsByPermission,
    namespaces: list(env.WORKOS_NAMESPACES, defaultWorkosNamespaces).filter((ns) => !internal.has(ns)),
    allowedOrgIds: list(env.WORKOS_ALLOWED_ORG_IDS),
  };
}

/**
 * The hard ceiling on a WorkOS login, whatever the mapping says: pull only, and only on
 * patterns inside the allowed namespaces. "*" and bare namespaces can't be bounded, so
 * they grant nothing.
 */
export function capWorkosGrants(grants: RepositoryGrants, namespaces: string[]): RepositoryGrants {
  const capped: RepositoryGrants = {};
  for (const [pattern, actions] of Object.entries(grants)) {
    const inside = namespaces.some((ns) => pattern.startsWith(`${ns}/`) && pattern.length > ns.length + 1);
    if (inside && actions.includes("pull")) {
      capped[pattern] = ["pull"];
    }
  }
  return capped;
}

// Remote key sets, per isolate, by URL: jose caches the keys and refetches on an unknown kid.
const keySets = new Map<string, JWTVerifyGetKey>();

export function workosKeySet(url: string): JWTVerifyGetKey {
  let keySet = keySets.get(url);
  if (!keySet) {
    keySet = createRemoteJWKSet(new URL(url));
    keySets.set(url, keySet);
  }
  return keySet;
}

/** Tests only: serve `url`'s keys from memory instead of fetching them. */
export function overrideWorkosKeySet(url: string, keySet: JWTVerifyGetKey): void {
  keySets.set(url, keySet);
}

const refused = { verified: false, payload: null };

export class WorkosTokens {
  constructor(readonly config: WorkosConfig) {}

  get issuer(): string {
    return this.config.issuer;
  }

  async verify(request: Request, token: string): Promise<AuthenticatorCheckCredentialsResponse> {
    try {
      const header = decodeProtectedHeader(token);
      if (typeof header.alg !== "string" || !WORKOS_ALGORITHMS.includes(header.alg)) {
        console.warn(`workos: alg ${String(header.alg)} is not accepted`);
        return refused;
      }
      if (KEY_SELECTING_HEADERS.some((name) => name in header)) {
        console.warn("workos: token header tries to choose its own key");
        return refused;
      }
      const { payload } = await jwtVerify(token, workosKeySet(this.config.jwksUrl), {
        algorithms: WORKOS_ALGORITHMS,
        issuer: this.config.issuer,
        requiredClaims: ["exp", "sub"],
        clockTolerance: CLOCK_TOLERANCE_SECONDS,
      });
      // AuthKit tokens carry no aud; client_id binds them to our application.
      if (payload.client_id !== this.config.clientId) {
        console.warn("workos: token was issued to another client");
        return refused;
      }
      if (typeof payload.exp !== "number" || Math.floor(Date.now() / 1000) >= payload.exp) {
        return refused;
      }
      const org = typeof payload.org_id === "string" ? payload.org_id : undefined;
      if (this.config.allowedOrgIds.length > 0 && (!org || !this.config.allowedOrgIds.includes(org))) {
        console.warn("workos: organization is not allowed");
        return refused;
      }
      return {
        verified: true,
        payload: {
          username: String(payload.sub),
          capabilities: [],
          repositories: this.grantsFor(payload.permissions),
          exp: payload.exp,
          aud: new URL(request.url).origin,
        },
      };
    } catch (error) {
      console.warn(`workos: ${(error as Error).message}`);
      return refused;
    }
  }

  /** The union of what each known permission grants, under the hard ceiling. */
  grantsFor(permissions: unknown): RepositoryGrants {
    const union: RepositoryGrants = {};
    const mapping = this.config.grantsByPermission;
    for (const permission of Array.isArray(permissions) ? permissions : []) {
      const name = String(permission);
      // Own keys only: a permission named "__proto__" or "constructor" grants nothing.
      const grants = Object.hasOwn(mapping, name) ? mapping[name] : {};
      for (const [pattern, actions] of Object.entries(grants)) {
        union[pattern] = [...new Set([...(union[pattern] ?? []), ...actions])];
      }
    }
    return capWorkosGrants(union, this.config.namespaces);
  }
}

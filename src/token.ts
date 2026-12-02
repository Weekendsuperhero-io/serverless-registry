import { decodeProtectedHeader, importJWK, jwtVerify } from "jose";
import { RegistryAuthProtocolTokenPayload, stripUsernamePasswordFromHeader, Authenticator } from "./auth";
import { parseRepositoryGrants } from "./scopes";
import { thumbprint, toEd25519PublicJwk } from "./tokens/ed25519-jwk.ts";
import { maxLifetimeSeconds } from "./tokens/lifetime.ts";

/**
 * Reduces an audience value to a canonical `host[:port]` string for comparison.
 *
 * Accepts the two spellings that are in use:
 *   - a full origin, e.g. "https://registry.example", which is what
 *     scripts/mint-token.ts writes by default
 *   - a bare host, e.g. "registry.example" or "registry.example:8787"
 *
 * The scheme is deliberately ignored. Two registries are distinguished by host,
 * not by whether a given request arrived over http or https, so comparing hosts
 * is what the cross-registry threat model actually calls for and it keeps local
 * http development working against tokens minted with an https audience.
 *
 * Returns null when the value is empty or cannot be read as either spelling.
 * Callers must treat null as a verification failure.
 */
function normalizeAudience(value: string): string | null {
  const trimmed = value.trim();
  if (trimmed === "") {
    return null;
  }

  // Absolute URL form.
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    try {
      const { host } = new URL(trimmed);
      return host === "" ? null : host.toLowerCase();
    } catch {
      return null;
    }
  }

  // Bare host form. Reject anything carrying a path, query, fragment, or
  // userinfo so that a malformed audience can never normalize onto another
  // host (e.g. "registry-a.example@registry-b.example").
  if (/[/?#@\\]/.test(trimmed)) {
    return null;
  }

  try {
    const { host } = new URL(`https://${trimmed}`);
    return host === "" ? null : host.toLowerCase();
  } catch {
    return null;
  }
}

/** Header algorithms a registry token may name: RFC 8037's EdDSA and RFC 9864's Ed25519. */
export const ACCEPTED_ALGORITHMS = ["EdDSA", "Ed25519"];

/**
 * Seconds of clock skew allowed on `nbf`. `exp` gets none: verifyScopedPayload
 * rejects a token from its expiry second on.
 */
export const CLOCK_TOLERANCE_SECONDS = 30;

/** Header parameters that name or embed a key. A token never chooses its own key. */
export const KEY_SELECTING_HEADERS = ["jwk", "jku", "x5u", "x5c", "x5t", "x5t#S256"];

/**
 * Parses JWT_REGISTRY_TOKENS_PUBLIC_KEYS, a JWKS (`{"keys": [...]}`) of Ed25519 public
 * keys. Each key's `kid` must be its RFC 7638 thumbprint, so a key cannot be listed
 * under another key's name. More than one key may be live while keys rotate. Throws on
 * anything malformed: a registry with a bad key list refuses every token.
 */
export async function parsePublicKeys(jwks: string): Promise<Map<string, CryptoKey>> {
  const parsed: unknown = JSON.parse(jwks);
  const list = (parsed as { keys?: unknown } | null)?.keys;
  if (!Array.isArray(list)) {
    throw new Error('JWT_REGISTRY_TOKENS_PUBLIC_KEYS must be a JWKS: {"keys": [...]}');
  }
  const keys = new Map<string, CryptoKey>();
  for (const entry of list as Record<string, unknown>[]) {
    const jwk = toEd25519PublicJwk(entry);
    const kid = entry.kid;
    if (typeof kid !== "string" || kid !== (await thumbprint(jwk))) {
      throw new Error("every key's kid must be its RFC 7638 SHA-256 thumbprint");
    }
    if (entry.alg !== undefined && !ACCEPTED_ALGORITHMS.includes(entry.alg as string)) {
      throw new Error(`key ${kid} names alg ${String(entry.alg)}; registry keys are EdDSA`);
    }
    if (keys.has(kid)) {
      throw new Error(`key ${kid} is listed twice`);
    }
    keys.set(kid, (await importJWK(jwk, "EdDSA")) as CryptoKey);
  }
  return keys;
}

export async function newRegistryTokens(jwks: string): Promise<RegistryTokens> {
  return new RegistryTokens(await parsePublicKeys(jwks));
}

export class RegistryTokens implements Authenticator {
  private publicKeys: Map<string, CryptoKey>;
  authmode: string;

  /** Tokens are minted elsewhere (scripts/mint-token.ts, through AWS KMS); this only verifies. */
  constructor(publicKeys: Map<string, CryptoKey>) {
    this.authmode = "RegistryTokens";
    this.publicKeys = publicKeys;
  }

  static checkIfV2OnlyPath(request: Request): boolean {
    return request.url.endsWith("/v2/");
  }

  /**
   * Verifies an Ed25519-signed registry token. The algorithm and the key both come
   * from this registry, never from the token: the header must name an accepted alg and
   * the kid of a configured key, may not carry a key of its own, and jose verifies only
   * with that key and only for ACCEPTED_ALGORITHMS, so no `none`, HMAC, RSA or ECDSA
   * token can pass.
   */
  async verifyToken(
    request: Request,
    token: string,
  ): Promise<{
    verified: boolean;
    payload: RegistryAuthProtocolTokenPayload | null;
  }> {
    try {
      const header = decodeProtectedHeader(token);
      if (typeof header.alg !== "string" || !ACCEPTED_ALGORITHMS.includes(header.alg)) {
        console.warn(`verifyToken: alg ${String(header.alg)} is not accepted`);
        return { verified: false, payload: null };
      }
      const presentKeyHeaders = KEY_SELECTING_HEADERS.filter((name) => name in header);
      if (presentKeyHeaders.length > 0) {
        console.warn(
          `verifyToken: token header carries ${presentKeyHeaders.join(", ")}; tokens never choose their key`,
        );
        return { verified: false, payload: null };
      }
      const key = typeof header.kid === "string" ? this.publicKeys.get(header.kid) : undefined;
      if (!key) {
        console.warn("verifyToken: token has no kid, or names a key this registry does not trust");
        return { verified: false, payload: null };
      }

      const { payload } = await jwtVerify(token, key, {
        algorithms: ACCEPTED_ALGORITHMS,
        typ: "JWT",
        requiredClaims: ["exp", "aud", "iat"],
        clockTolerance: CLOCK_TOLERANCE_SECONDS,
      });
      const claims = payload as unknown as RegistryAuthProtocolTokenPayload;

      // A valid signature only proves the token came from a trusted issuer. It
      // says nothing about which registry the issuer minted it for, so bind the
      // token to this registry before honouring any of its capabilities.
      if (!RegistryTokens.verifyAudience(request, claims)) {
        return { verified: false, payload: null };
      }

      return RegistryTokens.verifyScopedPayload(claims);
    } catch (error) {
      // Malformed tokens, bad signatures, wrong typ and expiry all end here.
      console.warn(`verifyToken: ${(error as Error).message}`);
      return { verified: false, payload: null };
    }
  }

  /**
   * Checks that this token was minted for this registry.
   *
   * The minter records the target registry in the `aud` claim. Without this
   * check, every registry that trusts the same key accepts tokens minted for any
   * of the others, so a token holder on one registry can cross into another (for
   * example dev into prod) with every grant the token carries.
   *
   * Tokens without a usable `aud` are rejected: `aud` is a required field of
   * RegistryAuthProtocolTokenPayload and the minter always sets it, so accepting
   * tokens that omit it would leave the bypass permanently open.
   */
  static verifyAudience(request: Request, payload: RegistryAuthProtocolTokenPayload): boolean {
    // Guard the type at runtime: RFC 7519 also permits `aud` to be an array,
    // which this registry does not issue and does not accept.
    if (typeof payload.aud !== "string") {
      console.warn("verifyToken: failed jwt verification: token is missing a string 'aud' claim");
      return false;
    }

    const audience = normalizeAudience(payload.aud);
    if (audience === null) {
      console.warn("verifyToken: failed jwt verification: token 'aud' claim is not a usable registry host");
      return false;
    }

    const expected = new URL(request.url).host.toLowerCase();
    if (audience !== expected) {
      // Neither value is secret, and a mismatch is usually a misconfigured
      // issuer, so log both to make that diagnosable.
      console.warn(
        `verifyToken: failed jwt verification: token audience "${audience}" does not match this registry "${expected}"`,
      );
      return false;
    }

    return true;
  }

  /**
   * Accepts an unexpired token and keeps only a well-formed `repositories` claim.
   *
   * Registry JWTs are authorized per repository by src/access.ts, not by the legacy
   * whole-registry `capabilities` claim: a token without `repositories` is still a
   * valid login (it may reach `/v2/`) but is denied on every repository route.
   */
  static verifyScopedPayload(payload: RegistryAuthProtocolTokenPayload) {
    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== "number" || now >= payload.exp) {
      console.warn("verifyToken: failed jwt verification: the token has no expiry or has expired");
      return { verified: false, payload: null };
    }
    const repositories = parseRepositoryGrants(payload.repositories);
    // The lifetime ceiling the minter applies, enforced here too: 24 hours if any grant
    // includes push, 30 days for pull-only machine tokens. It needs to know when the
    // token was minted, so iat is required and may not be in the future.
    if (typeof payload.iat !== "number" || payload.iat > now + CLOCK_TOLERANCE_SECONDS) {
      console.warn("verifyToken: failed jwt verification: the token has no iat, or an iat in the future");
      return { verified: false, payload: null };
    }
    if (payload.exp - payload.iat > maxLifetimeSeconds(repositories)) {
      console.warn("verifyToken: failed jwt verification: the token lives longer than its grants allow");
      return { verified: false, payload: null };
    }
    return { verified: true, payload: { ...payload, repositories } };
  }

  static verifyPayload(request: Request, payload: RegistryAuthProtocolTokenPayload) {
    // Check if token has expired
    const now = Math.floor(Date.now() / 1000);
    if (payload.exp && now >= payload.exp) {
      // The token has expired
      console.warn(`verifyV0Token: failed jwt verification: the token has expired`);
      return { verified: false, payload: null };
    }

    // ensure capabilities are satisfied
    switch (request.method) {
      // PULL or PUSH methods
      case "HEAD":
        // HEAD requests can be used by pushers like docker
        if (!payload.capabilities.includes("pull") && !payload.capabilities.includes("push")) {
          console.warn(
            `verifyToken: failed jwt verification: missing any capability for HEAD request in ${request.url}`,
          );
          return { verified: false, payload: null };
        }
        break;
      // PULL method
      case "GET":
        if (this.checkIfV2OnlyPath(request) && payload.capabilities.length === 0) {
          console.warn("verifyToken: failed jwt verification: missing any capabilities for GET request in /v2/");
          return { verified: false, payload: null };
        }

        if (this.checkIfV2OnlyPath(request)) {
          return { verified: true, payload };
        }

        if (!payload.capabilities.includes("pull")) {
          console.warn(
            `verifyToken: failed jwt verification: missing "pull" capability for ${request.method} HTTP method in ${request.url}`,
          );
          return { verified: false, payload: null };
        }
        break;

      // PUSH methods
      case "POST":
      case "PUT":
      case "DELETE":
      case "PATCH":
        if (!payload.capabilities.includes("push")) {
          console.warn(
            `verifyToken: failed jwt verification: missing "push" capability for ${request.method} HTTP method`,
          );
          return { verified: false, payload: null };
        }
        break;
      default:
        return { verified: false, payload: null };
    }

    return { verified: true, payload };
  }

  async checkCredentials(request: Request): Promise<{
    verified: boolean;
    payload: RegistryAuthProtocolTokenPayload | null;
  }> {
    const res = stripUsernamePasswordFromHeader(request);
    if ("verified" in res) {
      return res;
    }

    const [, password] = res;
    return this.verifyToken(request, password);
  }
}

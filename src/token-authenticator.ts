import { decodeJwt } from "jose";
import {
  stripUsernamePasswordFromHeader,
  type Authenticator,
  type AuthenticatorCheckCredentialsResponse,
} from "./auth";
import type { RegistryTokens } from "./token";
import type { WorkosTokens } from "./workos";

const refused: AuthenticatorCheckCredentialsResponse = { verified: false, payload: null };

/**
 * The token from `Authorization: Bearer <token>`, or the password of Basic credentials
 * (the username is ignored), as Docker, Tart and SideKick send it.
 */
export function bearerOrBasicToken(request: Request): string | undefined {
  const authorization = request.headers.get("Authorization") ?? "";
  const [scheme, value] = authorization.split(" ", 2);
  if (scheme?.toLowerCase() === "bearer") {
    return value?.trim() || undefined;
  }
  const basic = stripUsernamePasswordFromHeader(request);
  return Array.isArray(basic) ? basic[1] || undefined : undefined;
}

/**
 * Registry tokens (Ed25519, ours) and WorkOS access tokens (RS256, users'), told apart by
 * their unverified `iss` only to pick a verifier. Each verifier accepts only its own
 * algorithm and keys, so claiming the other's issuer gains nothing.
 */
export class TokenAuthenticator implements Authenticator {
  authmode = "Tokens";

  constructor(
    private readonly registryTokens: RegistryTokens | undefined,
    private readonly workos: WorkosTokens | undefined,
  ) {}

  async checkCredentials(request: Request): Promise<AuthenticatorCheckCredentialsResponse> {
    const token = bearerOrBasicToken(request);
    if (!token) {
      return refused;
    }
    let issuer: unknown;
    try {
      issuer = decodeJwt(token).iss;
    } catch {
      return refused;
    }
    if (this.workos && issuer === this.workos.issuer) {
      return this.workos.verify(request, token);
    }
    if (this.registryTokens) {
      return this.registryTokens.verifyToken(request, token);
    }
    return refused;
  }
}

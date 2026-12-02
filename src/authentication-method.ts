import { Env } from "..";
import { newRegistryTokens, RegistryTokens } from "./token";
import { UserAuthenticator } from "./user";
import type { AuthenticatorCredentials } from "./user";

// Imported keys, per isolate, by the JWKS text they came from.
const registryTokensByJwks = new Map<string, RegistryTokens>();

/**
 * A set JWT_REGISTRY_TOKENS_PUBLIC_KEYS always wins, even when it lists no keys: an
 * empty or malformed key list refuses every token rather than falling back to the
 * USERNAME/PASSWORD credentials.
 */
async function registryTokensFromEnv(jwks: string): Promise<RegistryTokens | undefined> {
  const cached = registryTokensByJwks.get(jwks);
  if (cached) {
    return cached;
  }
  try {
    const tokens = await newRegistryTokens(jwks);
    registryTokensByJwks.set(jwks, tokens);
    return tokens;
  } catch (error) {
    console.error(`JWT_REGISTRY_TOKENS_PUBLIC_KEYS is invalid, so every token is refused: ${(error as Error).message}`);
    return undefined;
  }
}

export async function authenticationMethodFromEnv(env: Env) {
  if (env.JWT_REGISTRY_TOKENS_PUBLIC_KEYS !== undefined && env.JWT_REGISTRY_TOKENS_PUBLIC_KEYS !== "") {
    return await registryTokensFromEnv(env.JWT_REGISTRY_TOKENS_PUBLIC_KEYS);
  } else if ((env.USERNAME && env.PASSWORD) || (env.READONLY_USERNAME && env.READONLY_PASSWORD)) {
    const credentials: AuthenticatorCredentials[] = [];

    if (env.USERNAME && env.PASSWORD) {
      credentials.push({ username: env.USERNAME, password: env.PASSWORD, capabilities: ["pull", "push"] });
    }
    if (env.READONLY_USERNAME && env.READONLY_PASSWORD) {
      credentials.push({ username: env.READONLY_USERNAME, password: env.READONLY_PASSWORD, capabilities: ["pull"] });
    }

    return new UserAuthenticator(credentials);
  }

  console.error(
    "Either env.JWT_REGISTRY_TOKENS_PUBLIC_KEYS must be set or both env.USERNAME, env.PASSWORD must be set or both env.READONLY_USERNAME, env.READONLY_PASSWORD must be set.",
  );

  // invalid configuration
  return undefined;
}

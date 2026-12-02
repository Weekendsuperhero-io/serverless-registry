import type { RegistryTokenCapability } from "./auth";

/**
 * Per-repository grants carried in a token's `repositories` claim.
 *
 * Keys are name patterns, values the actions allowed on matching repositories:
 *   - an exact repository name, e.g. "recipes/xcode"
 *   - a prefix ending in "/*", matching every name under it, e.g. "recipes/*"
 *     ("recipes/*" does not match the name "recipes" itself)
 *   - "*" alone, matching every repository
 */
export type RepositoryGrants = Record<string, RegistryTokenCapability[]>;

const actions: readonly RegistryTokenCapability[] = ["pull", "push"];

export function patternMatches(pattern: string, name: string): boolean {
  if (pattern === "*") {
    return true;
  }
  if (pattern.endsWith("/*")) {
    const prefix = pattern.slice(0, -1); // keeps the trailing "/"
    return name.length > prefix.length && name.startsWith(prefix);
  }
  return pattern === name;
}

/** The union of actions every matching pattern grants on `name`. */
export function allowedActions(grants: RepositoryGrants, name: string): Set<RegistryTokenCapability> {
  const allowed = new Set<RegistryTokenCapability>();
  for (const [pattern, granted] of Object.entries(grants)) {
    if (patternMatches(pattern, name)) {
      granted.forEach((action) => allowed.add(action));
    }
  }
  return allowed;
}

export function canAccess(
  grants: RepositoryGrants | undefined,
  name: string,
  action: RegistryTokenCapability,
): boolean {
  return grants !== undefined && allowedActions(grants, name).has(action);
}

/**
 * Validates an untrusted `repositories` claim. Returns undefined when it is absent
 * or malformed, which denies every repository route.
 */
export function parseRepositoryGrants(claim: unknown): RepositoryGrants | undefined {
  if (claim === null || typeof claim !== "object" || Array.isArray(claim)) {
    return undefined;
  }
  const grants: RepositoryGrants = {};
  for (const [pattern, value] of Object.entries(claim as Record<string, unknown>)) {
    if (pattern === "" || !Array.isArray(value)) {
      return undefined;
    }
    if (!value.every((action) => actions.includes(action as RegistryTokenCapability))) {
      return undefined;
    }
    grants[pattern] = value as RegistryTokenCapability[];
  }
  return grants;
}

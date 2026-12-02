import type { Env } from "..";

/** Top-level namespaces a repository may live under when ALLOWED_NAMESPACES is unset. */
export const defaultAllowedNamespaces = "base,recipes,internal";
/** Namespaces stored in the INTERNAL_REGISTRY bucket when INTERNAL_NAMESPACES is unset. */
export const defaultInternalNamespaces = "internal";

// The OCI distribution spec's repository name grammar.
const nameComponent = "[a-z0-9]+(?:(?:\\.|_|__|-+)[a-z0-9]+)*";
const nameGrammar = new RegExp(`^${nameComponent}(?:/${nameComponent})*$`);

export function isValidRepositoryName(name: string): boolean {
  return nameGrammar.test(name);
}

function parseList(raw: string): Set<string> {
  return new Set(
    raw
      .split(",")
      .map((entry) => entry.trim())
      .filter((entry) => entry !== ""),
  );
}

export function namespaceOf(name: string): string {
  return name.split("/")[0];
}

/**
 * True when `name` lives under an allowed namespace, e.g. "recipes/xcode".
 * ALLOWED_NAMESPACES="*" allows every name (upstream behaviour, for local tests).
 */
export function isInAllowedNamespace(name: string, env: Pick<Env, "ALLOWED_NAMESPACES">): boolean {
  const raw = env.ALLOWED_NAMESPACES ?? defaultAllowedNamespaces;
  if (raw.trim() === "*") {
    return true;
  }
  return name.includes("/") && parseList(raw).has(namespaceOf(name));
}

export function isInternalRepository(name: string, env: Pick<Env, "INTERNAL_NAMESPACES">): boolean {
  return parseList(env.INTERNAL_NAMESPACES ?? defaultInternalNamespaces).has(namespaceOf(name));
}

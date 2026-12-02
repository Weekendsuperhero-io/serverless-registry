// How long a registry token may live, by what it grants. Shared by the minter and the
// Worker, which enforces the same ceiling on every token it accepts. No relative
// imports, so scripts/ can import it.

/** A token that grants `push` anywhere lives at most 24 hours. */
export const MAX_PUSH_TOKEN_SECONDS = 24 * 60 * 60;
/** A pull-only token (a runner Mac's machine token) lives at most 30 days. */
export const MAX_PULL_ONLY_TOKEN_SECONDS = 30 * 24 * 60 * 60;

type Grants = Record<string, readonly string[]>;

/** True when no grant includes anything but `pull`. */
export function grantsArePullOnly(grants: Grants | undefined): boolean {
  return Object.values(grants ?? {}).every((actions) => actions.every((action) => action === "pull"));
}

/** The longest lifetime, in seconds, a token with these grants may have. */
export function maxLifetimeSeconds(grants: Grants | undefined): number {
  return grantsArePullOnly(grants) ? MAX_PULL_ONLY_TOKEN_SECONDS : MAX_PUSH_TOKEN_SECONDS;
}

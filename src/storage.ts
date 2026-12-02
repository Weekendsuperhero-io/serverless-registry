import type { Env } from "..";
import { isInternalRepository } from "./namespaces";

/**
 * Picks the bucket that holds `name`: internal namespaces live in INTERNAL_REGISTRY,
 * everything else in REGISTRY. Every handler and the garbage collector read
 * `env.REGISTRY`, so swapping it per request keeps each repository, its blobs,
 * uploads and GC inside one bucket.
 *
 * Returns undefined when an internal repository is requested but INTERNAL_REGISTRY
 * is not bound: such content must never fall back to the public bucket.
 */
export function envForRepository(env: Env, name: string | undefined): Env | undefined {
  if (name === undefined || !isInternalRepository(name, env)) {
    return { ...env };
  }
  if (!env.INTERNAL_REGISTRY) {
    console.error("INTERNAL_REGISTRY is not bound; refusing to serve internal repositories from REGISTRY");
    return undefined;
  }
  return { ...env, REGISTRY: env.INTERNAL_REGISTRY };
}

/** Every distinct bucket, for operations that span repositories (the catalog). */
export function allBuckets(env: Env): R2Bucket[] {
  return env.INTERNAL_REGISTRY && env.INTERNAL_REGISTRY !== env.REGISTRY
    ? [env.REGISTRY, env.INTERNAL_REGISTRY]
    : [env.REGISTRY];
}

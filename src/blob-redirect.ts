import type { Env } from "..";
import { isInternalRepository } from "./namespaces";
import { presignConfigFromEnv, presignR2Object } from "./presign";
import { symlinkHeader } from "./registry/r2";

const blobPath = /^\/v2\/(.+)\/blobs\/([a-z0-9]+(?:[+._-][a-z0-9]+)*:[a-zA-Z0-9=_-]+)$/;
const MAX_SYMLINK_HOPS = 4;

/**
 * The real object key of `name`'s blob `digest`, following cross-repository mount
 * "symlinks" (src/registry/r2.ts: mountExistingLayer stores the source repository's name
 * in the link's custom metadata). Undefined when the blob does not exist.
 */
export async function resolveBlobKey(bucket: R2Bucket, name: string, digest: string): Promise<string | undefined> {
  let current = name;
  for (let hop = 0; hop <= MAX_SYMLINK_HOPS; hop++) {
    const key = `${current}/blobs/${digest}`;
    const head = await bucket.head(key);
    if (!head) {
      return undefined;
    }
    const target = head.customMetadata?.[symlinkHeader];
    if (target === undefined) {
      return key;
    }
    if (target === current) {
      return undefined;
    }
    current = target;
  }
  return undefined;
}

/**
 * For an authorized `GET /v2/<name>/blobs/<digest>` of a repository in the REGISTRY
 * bucket, a 307 to a short-lived presigned R2 URL, so the bytes skip the Worker.
 * Undefined (stream through the Worker as before) for internal repositories, when
 * presigning is not configured, when the blob is not stored here, or on any error.
 */
export async function blobRedirect(request: Request, env: Env, name: string): Promise<Response | undefined> {
  if (request.method !== "GET") {
    return undefined;
  }
  const match = new URL(request.url).pathname.match(blobPath);
  if (!match || match[1] !== name || isInternalRepository(name, env)) {
    return undefined;
  }
  const config = presignConfigFromEnv(env);
  if (!config) {
    return undefined;
  }
  try {
    const key = await resolveBlobKey(env.REGISTRY, name, match[2]);
    if (key === undefined) {
      return undefined;
    }
    return new Response(null, {
      status: 307,
      headers: {
        "Location": await presignR2Object(config, key),
        "Cache-Control": "no-store",
        "Docker-Content-Digest": match[2],
      },
    });
  } catch (error) {
    console.error(`blob redirect for ${name}: ${(error as Error).message}; streaming instead`);
    return undefined;
  }
}

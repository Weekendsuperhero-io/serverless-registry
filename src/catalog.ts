import type { Env } from "..";
import { R2Registry } from "./registry/r2";
import { canAccess, type RepositoryGrants } from "./scopes";
import { allBuckets } from "./storage";

const defaultPageSize = 100;
const maxPageSize = 1000;
// Sorts after every key under "<repository>/manifests/", so listing resumes after it.
const afterManifests = "/manifests/\u{10FFFF}";

/**
 * GET /v2/_catalog across both buckets, listing only repositories the token can pull.
 *
 * `last` is a repository name, as the distribution spec defines it. A page can hold
 * fewer than `n` names when some are filtered out; the Link header still points on.
 */
export async function scopedCatalog(
  request: Request,
  env: Env,
  grants: RepositoryGrants | undefined,
): Promise<Response> {
  const url = new URL(request.url);
  const requested = parseInt(url.searchParams.get("n") ?? `${defaultPageSize}`, 10);
  const pageSize = Number.isInteger(requested) && requested > 0 ? Math.min(requested, maxPageSize) : defaultPageSize;
  const last = url.searchParams.get("last") ?? undefined;
  const startAfter = last ? `${last}${afterManifests}` : undefined;

  const names = new Set<string>();
  for (const bucket of allBuckets(env)) {
    const listed = await new R2Registry({ ...env, REGISTRY: bucket }).listRepositories(pageSize, startAfter);
    if ("response" in listed) {
      return listed.response;
    }
    listed.repositories.forEach((name) => names.add(name));
  }

  // Storage key order, as one bucket would list them: "a-b/manifests/" sorts before "a/b/manifests/".
  const byKey = (name: string) => `${name}/manifests/`;
  const page = [...names].sort((a, b) => (byKey(a) < byKey(b) ? -1 : 1)).slice(0, pageSize);
  const visible = page.filter((name) => canAccess(grants, name, "pull"));
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  // Like upstream, a non-empty page always links on; the page after the last is empty.
  if (page.length > 0) {
    const next = new URL(url);
    next.search = "";
    next.searchParams.set("n", `${pageSize}`);
    next.searchParams.set("last", page[page.length - 1]);
    headers["Link"] = `<${next.toString()}>; rel="next"`;
  }
  return new Response(JSON.stringify({ repositories: visible }), { headers });
}

import type { Env } from "..";
import type { RegistryAuthProtocolTokenPayload } from "./auth";
import { deniedResponse, nameInvalidResponse, unsupportedResponse } from "./access-errors";
import { isInAllowedNamespace, isInternalRepository, isValidRepositoryName } from "./namespaces";
import v2Router from "./router";
import { canAccess } from "./scopes";

export type RouteAccess =
  | { kind: "root" }
  | { kind: "catalog" }
  | { kind: "repository"; name: string; method: string; mountFrom?: string }
  | { kind: "unknown" };

/**
 * Classifies a request with the v2 router's own route table, in its order, so the
 * repository name is extracted exactly as the handler that will run sees it.
 */
export function classifyRequest(request: Request): RouteAccess {
  const url = new URL(request.url);
  for (const [method, pattern, , path] of v2Router.routes) {
    if (method !== request.method && method !== "ALL") {
      continue;
    }
    const match = url.pathname.match(pattern);
    if (!match) {
      continue;
    }
    // itty stores route paths without a trailing slash, e.g. "/v2" and "/v2/:name+/blobs/uploads".
    if (path === "/v2") {
      return { kind: "root" };
    }
    if (path === "/v2/_catalog") {
      return { kind: "catalog" };
    }
    const name = match.groups?.name;
    if (!name) {
      return { kind: "unknown" };
    }
    const isUploadStart = request.method === "POST" && (path ?? "").endsWith("/blobs/uploads");
    const from = url.searchParams.get("from");
    const mountFrom = isUploadStart && url.searchParams.has("mount") && from ? from : undefined;
    return { kind: "repository", name, method: request.method, mountFrom };
  }
  return { kind: "unknown" };
}

export type Authorized = { request: Request; access: RouteAccess };

/**
 * Applies per-repository grants: GET needs pull, HEAD needs pull or push (pushers
 * probe for existing blobs), every mutation needs push. Returns a Response to send
 * instead of dispatching when the request is not allowed.
 */
export function authorizeRequest(
  request: Request,
  payload: RegistryAuthProtocolTokenPayload,
  env: Env,
): Authorized | Response {
  const access = classifyRequest(request);
  if (access.kind === "unknown") {
    return unsupportedResponse();
  }
  if (access.kind !== "repository") {
    return { request, access };
  }

  const { name, method } = access;
  if (!isValidRepositoryName(name)) {
    return nameInvalidResponse(name);
  }
  if (!isInAllowedNamespace(name, env)) {
    return deniedResponse(`repository ${name} is outside the allowed namespaces`);
  }
  const grants = payload.repositories;
  const allowed =
    method === "GET"
      ? canAccess(grants, name, "pull")
      : method === "HEAD"
        ? canAccess(grants, name, "pull") || canAccess(grants, name, "push")
        : canAccess(grants, name, "push");
  if (!allowed) {
    return deniedResponse(`token does not grant ${method === "GET" ? "pull" : "push"} on ${name}`);
  }

  if (access.mountFrom !== undefined && !mayMountFrom(access.mountFrom, name, payload, env)) {
    // Mounting is an optimisation: without pull on the source, or across buckets, the
    // registry starts an ordinary upload instead, as the distribution spec allows.
    const url = new URL(request.url);
    url.searchParams.delete("mount");
    url.searchParams.delete("from");
    return { request: new Request(url, request), access: { ...access, mountFrom: undefined } };
  }
  return { request, access };
}

function mayMountFrom(from: string, target: string, payload: RegistryAuthProtocolTokenPayload, env: Env): boolean {
  return (
    isValidRepositoryName(from) &&
    isInAllowedNamespace(from, env) &&
    canAccess(payload.repositories, from, "pull") &&
    isInternalRepository(from, env) === isInternalRepository(target, env)
  );
}

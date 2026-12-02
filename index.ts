/**
 * The core server that runs on a Cloudflare worker.
 */

import { Router } from "itty-router";
import { AuthErrorResponse, InternalError } from "./src/errors";
import v2Router from "./src/router";
import { authenticationMethodFromEnv } from "./src/authentication-method";
import { Registry } from "./src/registry/registry";
import { R2Registry } from "./src/registry/r2";
import { authorizeRequest } from "./src/access";
import { scopedCatalog } from "./src/catalog";
import { envForRepository } from "./src/storage";
import { blobRedirect } from "./src/blob-redirect";

// A full compatibility mode means that the r2 registry will try its best to
// help the client on the layer push. See how we let the client push layers with chunked uploads for more information.
type PushCompatibilityMode = "full" | "none";

export interface Env {
  REGISTRY: R2Bucket;
  /** Bucket for INTERNAL_NAMESPACES (default "internal"); never served from REGISTRY. */
  INTERNAL_REGISTRY?: R2Bucket;
  /** Comma-separated top-level namespaces repositories may use; "*" allows any. Default "base,recipes,internal". */
  ALLOWED_NAMESPACES?: string;
  /** Comma-separated namespaces stored in INTERNAL_REGISTRY. Default "internal". */
  INTERNAL_NAMESPACES?: string;
  ENVIRONMENT: string;
  /** JWKS of the Ed25519 keys registry tokens may be signed with; see docs/makeyourhero.md. */
  JWT_REGISTRY_TOKENS_PUBLIC_KEYS?: string;
  /** WorkOS AuthKit logins for users; empty or unset turns them off. See docs/makeyourhero.md. */
  WORKOS_CLIENT_ID?: string;
  /** Defaults to https://api.workos.com/user_management/<WORKOS_CLIENT_ID>. */
  WORKOS_ISSUER?: string;
  /** Defaults to https://api.workos.com/sso/jwks/<WORKOS_CLIENT_ID>. */
  WORKOS_JWKS_URL?: string;
  /** JSON: WorkOS permission -> repository grants; capped to pull on WORKOS_NAMESPACES. */
  REGISTRY_WORKOS_PERMISSION_GRANTS?: string;
  /** Namespaces a WorkOS login may reach (never internal ones). Default "base,recipes". */
  WORKOS_NAMESPACES?: string;
  /** Comma-separated WorkOS organization ids allowed to log in; empty allows any. */
  WORKOS_ALLOWED_ORG_IDS?: string;
  /** Presigned blob downloads from REGISTRY; any of the four missing turns them off. */
  R2_ACCOUNT_ID?: string;
  R2_REGISTRY_BUCKET_NAME?: string;
  R2_ACCESS_KEY_ID?: string;
  R2_SECRET_ACCESS_KEY?: string;
  /** Lifetime of a presigned blob URL in seconds, 60 to 900. Default 300. */
  PRESIGNED_URL_TTL_SECONDS?: string;
  USERNAME?: string;
  PASSWORD?: string;
  READONLY_USERNAME?: string;
  READONLY_PASSWORD?: string;
  PUSH_COMPATIBILITY_MODE?: PushCompatibilityMode;
  REGISTRIES_JSON?: string; // should be in the format of RegistryConfiguration[];
  REGISTRY_CLIENT: Registry;
}

const router = Router();

/**
 * V2 Api
 */
router.all("/v2/*", v2Router.fetch);

router.all("*", () => new Response("Not Found.", { status: 404 }));

export default {
  async fetch(request: Request, env: Env, context?: ExecutionContext) {
    if (!ensureConfig(env)) {
      return new AuthErrorResponse(request);
    }

    const authMethod = await authenticationMethodFromEnv(env);
    if (!authMethod) {
      return new AuthErrorResponse(request);
    }

    const credentials = await authMethod.checkCredentials(request);
    if (!credentials.verified) {
      console.warn(`Not Authorized. authmode=${authMethod.authmode}. verified=false`);
      return new AuthErrorResponse(request);
    }

    // Per-repository grants decide what this token may do; see src/access.ts.
    const authorized = authorizeRequest(request, credentials.payload!, env);
    if (authorized instanceof Response) {
      return authorized;
    }
    const { access } = authorized;
    if (access.kind === "catalog") {
      return scopedCatalog(request, env, credentials.payload!.repositories);
    }

    const routedEnv = envForRepository(env, access.kind === "repository" ? access.name : undefined);
    if (routedEnv === undefined) {
      return new InternalError();
    }
    routedEnv.REGISTRY_CLIENT = new R2Registry(routedEnv);
    // Blobs in the REGISTRY bucket may be served by a short-lived presigned R2 URL.
    if (access.kind === "repository") {
      const redirect = await blobRedirect(authorized.request, routedEnv, access.name);
      if (redirect) {
        return redirect;
      }
    }
    try {
      // Dispatch the request to the appropriate route
      const res = await router.fetch(authorized.request, routedEnv, context);
      return res;
    } catch (err) {
      if (err instanceof Response) {
        console.warn(`${request.method} ${err.status} ${err.url}`);
        return err;
      }

      // Unexpected error
      if (err instanceof Error) {
        console.error(
          "An error has been thrown by the router:\n",
          `${err.name}: ${err.message}: ${err.cause}: ${err.stack}`,
        );
        return new InternalError();
      }

      console.error(
        "An error has been thrown and is neither a Response or an Error, JSON.stringify() =",
        JSON.stringify(err),
      );
      return new InternalError();
    }
  },
} satisfies ExportedHandler<Env>;

const ensureConfig = (env: Env): boolean => {
  if (!env.REGISTRY) {
    console.error(
      "env.REGISTRY is not setup. Please setup an R2 bucket and add the binding in your wrangler config file. Try 'bunx wrangler --env production r2 bucket create r2-registry'",
    );
    return false;
  }

  return true;
};

import { env } from "cloudflare:workers";
import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import worker, { Env } from "../index";
import type { RepositoryGrants } from "../src/scopes";
import { getSHA256 } from "../src/user";
import { claimsFor, jwksOf, mintWith, newTestKey, signRaw } from "./token-helpers";

export const host = "registry.makeyourhero.test";

const key = newTestKey();

/** The deployment's settings: JWT auth only, default namespaces, both buckets. */
export async function scopedEnv(overrides: Partial<Env> = {}): Promise<Env> {
  return {
    ...(env as Env),
    JWT_REGISTRY_TOKENS_PUBLIC_KEYS: jwksOf(await key),
    USERNAME: undefined,
    PASSWORD: undefined,
    READONLY_USERNAME: undefined,
    READONLY_PASSWORD: undefined,
    ALLOWED_NAMESPACES: undefined,
    ...overrides,
  };
}

export async function mint(repositories?: RepositoryGrants, minutes = 30): Promise<string> {
  const signingKey = await key;
  const aud = `https://${host}`;
  if (repositories !== undefined && minutes > 0) {
    return mintWith(signingKey, { aud, repositories, ttlMinutes: minutes });
  }
  // Tokens the minter refuses to make, signed by the trusted key: no grants, or expired.
  const claims = claimsFor(aud, { exp: Math.floor(Date.now() / 1000) + minutes * 60, repositories });
  return signRaw(signingKey, { alg: "EdDSA", typ: "JWT", kid: signingKey.signer.kid }, claims);
}

export async function call(
  method: string,
  path: string,
  token: string,
  body: BodyInit | null = null,
  headers: Record<string, string> = {},
  bindings?: Env,
): Promise<Response> {
  const url = path.startsWith("http") ? path : `https://${host}${path}`;
  const request = new Request(url, {
    method,
    body,
    headers: { ...headers, Authorization: `Basic ${btoa(`v0:${token}`)}` },
  });
  const ctx = createExecutionContext();
  const res = (await worker.fetch(request, bindings ?? (await scopedEnv()), ctx)) as Response;
  await waitOnExecutionContext(ctx);
  return res;
}

/** Uploads `data` as a blob in one PATCH and returns its digest. */
export async function pushBlob(name: string, data: string, token: string): Promise<string> {
  const digest = await getSHA256(data);
  const start = await call("POST", `/v2/${name}/blobs/uploads/`, token);
  if (start.status !== 202) throw new Error(`upload start ${start.status}`);
  const patched = await call("PATCH", start.headers.get("location")!, token, data);
  if (patched.status !== 202) throw new Error(`upload patch ${patched.status}`);
  const done = await call("PUT", `${patched.headers.get("location")!}&digest=${digest}`, token);
  if (done.status !== 201) throw new Error(`upload put ${done.status}`);
  return digest;
}

/** Pushes a one-layer manifest with the given media types and returns the response. */
export async function pushManifest(
  name: string,
  tag: string,
  token: string,
  mediaTypes = { manifest: "application/vnd.oci.image.manifest.v1+json", layer: "application/octet-stream" },
  artifactType?: string,
): Promise<{ res: Response; body: string }> {
  const layer = await pushBlob(name, `layer-${name}-${tag}`, token);
  const config = await pushBlob(name, "{}", token);
  const manifest = {
    schemaVersion: 2,
    mediaType: mediaTypes.manifest,
    ...(artifactType ? { artifactType } : {}),
    config: { mediaType: "application/vnd.oci.empty.v1+json", digest: config, size: 2 },
    layers: [{ mediaType: mediaTypes.layer, digest: layer, size: `layer-${name}-${tag}`.length }],
  };
  const body = JSON.stringify(manifest);
  const res = await call("PUT", `/v2/${name}/manifests/${tag}`, token, body, {
    "Content-Type": mediaTypes.manifest,
  });
  return { res, body };
}

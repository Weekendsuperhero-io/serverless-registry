import { afterEach, describe, expect, test } from "vitest";
import { env } from "cloudflare:workers";
import { reset } from "cloudflare:test";
import { Env } from "../index";
import { call, mint, pushBlob, pushManifest, scopedEnv } from "./scoped-helpers";

afterEach(async () => {
  await reset();
});

const admin = () => mint({ "*": ["pull", "push"] });

describe("scoped tokens", () => {
  test("a recipes/* pull token pulls recipes but nothing else, and cannot push", async () => {
    const owner = await admin();
    await pushManifest("recipes/xcode", "latest", owner);
    await pushManifest("internal/macos", "latest", owner);
    const reader = await mint({ "recipes/*": ["pull"] });

    expect((await call("GET", "/v2/recipes/xcode/manifests/latest", reader)).status).toBe(200);
    expect((await call("HEAD", "/v2/recipes/xcode/manifests/latest", reader)).status).toBe(200);
    expect((await call("GET", "/v2/recipes/xcode/tags/list", reader)).status).toBe(200);
    expect((await call("GET", "/v2/internal/macos/manifests/latest", reader)).status).toBe(403);
    expect((await call("POST", "/v2/recipes/xcode/blobs/uploads/", reader)).status).toBe(403);
    expect((await call("POST", "/v2/base/macos/blobs/uploads/", reader)).status).toBe(403);
    expect((await call("DELETE", "/v2/recipes/xcode/manifests/latest", reader)).status).toBe(403);
  });

  test("a token without a repositories claim logs in but reaches no repository", async () => {
    await pushManifest("recipes/xcode", "latest", await admin());
    const legacy = await mint(undefined);

    expect((await call("GET", "/v2/", legacy)).status).toBe(200);
    expect((await call("GET", "/v2/recipes/xcode/manifests/latest", legacy)).status).toBe(403);
    const catalog = await call("GET", "/v2/_catalog", legacy);
    expect(await catalog.json()).toEqual({ repositories: [] });
  });

  test("expired tokens are rejected", async () => {
    const expired = await mint({ "*": ["pull"] }, -1);
    expect((await call("GET", "/v2/", expired)).status).toBe(401);
  });

  test("pushes outside the allowed namespaces or the OCI grammar are rejected", async () => {
    const owner = await admin();
    expect((await call("POST", "/v2/library/ubuntu/blobs/uploads/", owner)).status).toBe(403);
    expect((await call("POST", "/v2/recipes/blobs/uploads/", owner)).status).toBe(403);
    expect((await call("POST", "/v2/Recipes/x/blobs/uploads/", owner)).status).toBe(400);
    const custom = await scopedEnv({ ALLOWED_NAMESPACES: "recipes" });
    expect((await call("POST", "/v2/base/macos/blobs/uploads/", owner, null, {}, custom)).status).toBe(403);
  });

  test("the catalog lists only what the token can pull, from both buckets", async () => {
    const owner = await admin();
    for (const name of ["base/macos", "internal/macos", "recipes/xcode"]) {
      await pushManifest(name, "latest", owner);
    }
    const all = await call("GET", "/v2/_catalog", owner);
    expect(await all.json()).toEqual({ repositories: ["base/macos", "internal/macos", "recipes/xcode"] });

    const reader = await mint({ "recipes/*": ["pull"], "base/macos": ["push"] });
    const visible = await call("GET", "/v2/_catalog", reader);
    expect(await visible.json()).toEqual({ repositories: ["recipes/xcode"] });

    const firstPage = await call("GET", "/v2/_catalog?n=1", owner);
    expect(await firstPage.json()).toEqual({ repositories: ["base/macos"] });
    const next = firstPage.headers.get("Link")!.split(";")[0].slice(1, -1);
    expect(await (await call("GET", next, owner)).json()).toEqual({ repositories: ["internal/macos"] });
  });
});

describe("internal bucket", () => {
  test("internal repositories are stored only in INTERNAL_REGISTRY", async () => {
    const { res } = await pushManifest("internal/macos", "latest", await admin());
    expect(res.status).toBe(201);
    const bindings = env as Env;
    expect((await bindings.INTERNAL_REGISTRY!.list({ prefix: "internal/macos/" })).objects.length).toBeGreaterThan(0);
    expect((await bindings.REGISTRY.list({ prefix: "internal/" })).objects).toHaveLength(0);
  });

  test("without an INTERNAL_REGISTRY binding, internal repositories fail closed", async () => {
    const unbound = await scopedEnv({ INTERNAL_REGISTRY: undefined });
    const res = await call("POST", "/v2/internal/macos/blobs/uploads/", await admin(), null, {}, unbound);
    expect(res.status).toBe(500);
    expect((await (env as Env).REGISTRY.list({ prefix: "internal/" })).objects).toHaveLength(0);
  });
});

describe("blob mounts", () => {
  const mountPath = (target: string, from: string, digest: string) =>
    `/v2/${target}/blobs/uploads/?mount=${encodeURIComponent(digest)}&from=${encodeURIComponent(from)}`;

  test("a mount needs pull on the source; without it an ordinary upload starts", async () => {
    const digest = await pushBlob("recipes/source", "shared layer", await admin());

    const allowed = await mint({ "recipes/source": ["pull"], "recipes/target": ["push"] });
    expect((await call("POST", mountPath("recipes/target", "recipes/source", digest), allowed)).status).toBe(201);

    const pushOnly = await mint({ "recipes/other": ["push"] });
    const res = await call("POST", mountPath("recipes/other", "recipes/source", digest), pushOnly);
    expect(res.status).toBe(202);
    expect((await call("HEAD", `/v2/recipes/other/blobs/${digest}`, pushOnly)).status).toBe(404);
  });

  test("a mount never crosses between the internal and public buckets", async () => {
    const owner = await admin();
    const digest = await pushBlob("internal/macos", "private layer", owner);
    expect((await call("POST", mountPath("recipes/leak", "internal/macos", digest), owner)).status).toBe(202);
    expect((await call("HEAD", `/v2/recipes/leak/blobs/${digest}`, owner)).status).toBe(404);
  });
});

describe("artifacts", () => {
  test("OCI artifact manifests with custom media types round-trip", async () => {
    const owner = await admin();
    for (const layer of ["application/vnd.cirruslabs.tart.disk.v2", "application/vnd.makeyourhero.sidekick.disk.v1"]) {
      const types = { manifest: "application/vnd.oci.image.manifest.v1+json", layer };
      const { res, body } = await pushManifest(
        "recipes/vm",
        "v1",
        owner,
        types,
        "application/vnd.makeyourhero.sidekick.vm.v1",
      );
      expect(res.status).toBe(201);
      const pulled = await call("GET", "/v2/recipes/vm/manifests/v1", owner);
      expect(await pulled.text()).toBe(body);
      expect(pulled.headers.get("Content-Type")).toBe(types.manifest);
    }
  });
});

import { describe, expect, test } from "vitest";
import { presignGetUrl, presignTtlSeconds, r2ObjectUrl } from "../src/presign";
import { call, mint, pushBlob, pushManifest, scopedEnv } from "./scoped-helpers";

const r2 = {
  R2_ACCOUNT_ID: "0123456789abcdef0123456789abcdef",
  R2_REGISTRY_BUCKET_NAME: "makeyourhero-registry",
  R2_ACCESS_KEY_ID: "test-access-key",
  R2_SECRET_ACCESS_KEY: "test-secret-key",
};
const admin = () => mint({ "*": ["pull", "push"] });
const reader = () => mint({ "recipes/*": ["pull"], "internal/*": ["pull"] });

describe("presigned URLs", () => {
  test("SigV4 query signing reproduces AWS's documented example", async () => {
    // docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html, "An example".
    const url = await presignGetUrl({
      url: new URL("https://examplebucket.s3.amazonaws.com/test.txt"),
      accessKeyId: "AKIAIOSFODNN7EXAMPLE",
      secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      region: "us-east-1",
      expiresSeconds: 86400,
      datetime: "20130524T000000Z",
    });
    expect(new URL(url).searchParams.get("X-Amz-Signature")).toBe(
      "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404",
    );
  });

  test("the lifetime defaults to 300 s and is clamped to 60..900 s", () => {
    expect(presignTtlSeconds(undefined)).toBe(300);
    expect(presignTtlSeconds("nonsense")).toBe(300);
    expect(presignTtlSeconds("5")).toBe(60);
    expect(presignTtlSeconds("120")).toBe(120);
    expect(presignTtlSeconds("86400")).toBe(900);
  });

  test("object URLs encode each key segment, so a digest's ':' is %3A", () => {
    const url = r2ObjectUrl({ accountId: "acct", bucket: "b" }, "recipes/x/blobs/sha256:ab");
    expect(url.toString()).toBe("https://acct.r2.cloudflarestorage.com/b/recipes/x/blobs/sha256%3Aab");
  });
});

describe("blob downloads redirect to presigned R2 URLs", () => {
  test("a recipes/ blob answers 307 to a signed, short-lived URL for its exact key", async () => {
    const digest = await pushBlob("recipes/xcode", "layer bytes", await admin());
    const env = await scopedEnv({ ...r2, PRESIGNED_URL_TTL_SECONDS: "120" });
    const res = await call("GET", `/v2/recipes/xcode/blobs/${digest}`, await reader(), null, {}, env);
    expect(res.status).toBe(307);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(res.headers.get("Docker-Content-Digest")).toBe(digest);
    const location = new URL(res.headers.get("Location")!);
    expect(location.host).toBe(`${r2.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`);
    expect(location.pathname).toBe(`/makeyourhero-registry/recipes/xcode/blobs/${digest.replace(":", "%3A")}`);
    expect(location.searchParams.get("X-Amz-Expires")).toBe("120");
    expect(location.searchParams.get("X-Amz-Algorithm")).toBe("AWS4-HMAC-SHA256");
    expect(location.searchParams.get("X-Amz-SignedHeaders")).toBe("host");
    expect(location.searchParams.get("X-Amz-Credential")).toMatch(/^test-access-key\/\d{8}\/auto\/s3\/aws4_request$/);
    expect(location.searchParams.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
  });

  test("a mounted blob redirects to the object it links to", async () => {
    const digest = await pushBlob("recipes/source", "shared layer", await admin());
    const mount = `/v2/recipes/target/blobs/uploads/?mount=${encodeURIComponent(digest)}&from=recipes/source`;
    expect((await call("POST", mount, await admin())).status).toBe(201);
    const res = await call("GET", `/v2/recipes/target/blobs/${digest}`, await reader(), null, {}, await scopedEnv(r2));
    expect(res.status).toBe(307);
    expect(new URL(res.headers.get("Location")!).pathname).toBe(
      `/makeyourhero-registry/recipes/source/blobs/${digest.replace(":", "%3A")}`,
    );
  });

  test("internal/ blobs always stream through the Worker", async () => {
    const digest = await pushBlob("internal/macos", "macos layer", await admin());
    const res = await call("GET", `/v2/internal/macos/blobs/${digest}`, await reader(), null, {}, await scopedEnv(r2));
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("macos layer");
  });

  test("without all four R2 settings, blobs stream as before", async () => {
    const digest = await pushBlob("recipes/xcode", "layer bytes", await admin());
    const env = await scopedEnv({ ...r2, R2_SECRET_ACCESS_KEY: undefined });
    const res = await call("GET", `/v2/recipes/xcode/blobs/${digest}`, await reader(), null, {}, env);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("layer bytes");
  });

  test("HEAD, manifests and missing blobs are unchanged", async () => {
    const token = await admin();
    const { res: pushed } = await pushManifest("recipes/xcode", "latest", token);
    expect(pushed.status).toBe(201);
    const env = await scopedEnv(r2);
    const digest = await pushBlob("recipes/xcode", "layer bytes", token);
    expect((await call("HEAD", `/v2/recipes/xcode/blobs/${digest}`, token, null, {}, env)).status).toBe(200);
    expect((await call("GET", "/v2/recipes/xcode/manifests/latest", token, null, {}, env)).status).toBe(200);
    const missing = `sha256:${"0".repeat(64)}`;
    expect((await call("GET", `/v2/recipes/xcode/blobs/${missing}`, token, null, {}, env)).status).toBe(404);
  });

  test("a reader without pull on the repository gets 403, not a URL", async () => {
    const digest = await pushBlob("recipes/xcode", "layer bytes", await admin());
    const outsider = await mint({ "base/*": ["pull"] });
    const res = await call("GET", `/v2/recipes/xcode/blobs/${digest}`, outsider, null, {}, await scopedEnv(r2));
    expect(res.status).toBe(403);
    expect(res.headers.get("Location")).toBeNull();
  });
});

# makeyourhero registry

This fork of Cloudflare's serverless-registry runs at `registry.makeyourhero.com`
as the Worker `makeyourhero-registry` (`wrangler.jsonc`). It adds per-repository
grants, fixed namespaces and a separate bucket for internal images.

## Namespaces and buckets

| Namespace   | Holds                                                          | Bucket (binding)                                       |
| ----------- | -------------------------------------------------------------- | ------------------------------------------------------ |
| `base/`     | base images users may pull                                     | `makeyourhero-registry` (`REGISTRY`)                   |
| `recipes/`  | recipes built on a base: the value-add, gated by sign-in later | `makeyourhero-registry` (`REGISTRY`)                   |
| `internal/` | macOS images for Macs we own; never served to users            | `makeyourhero-registry-internal` (`INTERNAL_REGISTRY`) |

- Repository names must follow the OCI name grammar and start with a namespace in
  `ALLOWED_NAMESPACES` (default `base,recipes,internal`), e.g. `recipes/xcode-26`.
  Anything else gets `403 DENIED` (or `400 NAME_INVALID` for a malformed name).
- Namespaces in `INTERNAL_NAMESPACES` (default `internal`) are read and written only
  in `INTERNAL_REGISTRY`. If that binding is missing they fail with a 500; they never
  fall back to the public bucket.
- Every handler and the garbage collector work on one bucket per request, so blobs,
  uploads and GC stay inside the bucket of the repository they belong to.
- A blob mount (`POST …/blobs/uploads/?mount=&from=`) needs push on the target and
  pull on the source, and both must be in the same bucket. Otherwise the registry starts
  an ordinary upload instead, which the distribution spec allows.

Apple's licence forbids redistributing macOS, so macOS disks go only to `internal/`.
Public recipes must not contain disk snapshots of Apple software.

## Tokens

Tokens are ES256 JWTs verified with `JWT_REGISTRY_TOKENS_PUBLIC_KEY`:

```json
{
  "sub": "user_01H…",
  "aud": "https://registry.makeyourhero.com",
  "iat": 1796171683,
  "exp": 1796175283,
  "capabilities": [],
  "repositories": { "base/*": ["pull"], "recipes/*": ["pull"], "internal/*": ["pull", "push"] }
}
```

- `aud` must name this registry's host; `exp` is required.
- `repositories` maps patterns to actions. A pattern is an exact name, a prefix
  ending in `/*` (every name under it, not the prefix itself), or `*`. Actions from
  all matching patterns add up.
- GET needs `pull`. HEAD needs `pull` or `push` (pushers probe for blobs). PUT, POST,
  PATCH and DELETE, including `…/gc`, need `push`.
- A token without a valid `repositories` claim is still a valid login: it reaches
  `/v2/` and sees an empty catalog, but every repository route returns `403 DENIED`.
  The old whole-registry `capabilities` claim no longer grants anything.
- `/v2/_catalog` covers both buckets and lists only repositories the token can pull.
  `last` is a repository name.
- Static `USERNAME`/`PASSWORD` (and `READONLY_*`) secrets still work when no public key
  is set and act as `{"*": capabilities}`. Use them only to bootstrap.

```sh
pnpm generate-keys ~/.config/makeyourhero/registry.key   # prints the public key
pnpm mint-token --key ~/.config/makeyourhero/registry.key --sub mac-mini-1 \
  --ttl-minutes 1440 --grant 'internal/*=pull' --grant 'base/*=pull'
```

## Logging in

The registry reads credentials from HTTP Basic auth: the username is ignored and the
password is the JWT. Unauthenticated requests get `401` with `WWW-Authenticate: Basic`.
It does not implement the Bearer token-realm flow.

- Docker: `docker login registry.makeyourhero.com -u token -p "$JWT"`.
- Tart: `TART_REGISTRY_USERNAME=token TART_REGISTRY_PASSWORD="$JWT" tart pull …`, or a
  Docker credential helper.
- SideKick: send `Authorization: Basic base64("token:" + JWT)` on every request. Its
  `OCI.authenticate()` currently asks a Bearer realm anonymously, so it needs this change.

## Planned: WorkOS token endpoint (design only)

`POST https://registry.makeyourhero.com/token` (or a separate Worker) will exchange a
WorkOS AuthKit access token for a short-lived registry token:

1. Read `Authorization: Bearer <WorkOS access token>`.
2. Verify it against the JWKS named by
   `https://api.workos.com/user_management/<clientId>/.well-known/openid-configuration`
   (cache the keys), check `exp` and that `client_id` equals our client ID. AuthKit
   access tokens carry no `aud` by default.
3. Map `org_id`, `role` and `permissions` to grants, e.g. every signed-in user gets
   `base/*` pull, the `recipes:pull` permission adds `recipes/*` pull, and only our own
   organization's `registry:push` adds push. `internal/*` is never granted this way.
4. Sign a registry JWT (`sub` = WorkOS user ID, `exp` ≤ 1 hour) with the private key,
   held as a Worker secret, and return `{ "token": "…", "expires_in": 3600 }`.

Clients then use that token as the Basic-auth password, as above.

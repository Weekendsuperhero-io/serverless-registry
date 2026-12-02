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

A registry token is a compact JWS signed with **Ed25519** (EdDSA, RFC 8032 and RFC 8037):

```jsonc
// protected header
{ "alg": "EdDSA", "typ": "JWT", "kid": "<RFC 7638 thumbprint of the signing key>" }
// claims
{
  "sub": "mac-mini-1",
  "aud": "https://registry.makeyourhero.com",
  "iat": 1796171683,
  "exp": 1796175283,
  "capabilities": [],
  "repositories": { "base/*": ["pull"], "recipes/*": ["pull"], "internal/*": ["pull", "push"] }
}
```

### What the Worker accepts

- `alg` must be `EdDSA` (RFC 8037) or `Ed25519` (RFC 9864, the same algorithm). The Worker
  checks this before anything else and verifies with jose using only those two, so `none`,
  HMAC, RSA and ECDSA tokens never verify.
- `kid` is required and must name a key in `JWT_REGISTRY_TOKENS_PUBLIC_KEYS`. The token never
  picks its key: a header carrying `jwk`, `jku`, `x5u`, `x5c`, `x5t` or `x5t#S256` is
  refused outright.
- `typ` must be `JWT`. `exp` and `aud` are required. `exp` is enforced to the second; a
  30-second clock tolerance applies only to `nbf`.
- `aud` must name this registry's host (scheme ignored, port compared).
- `repositories` maps patterns to actions. A pattern is an exact name, a prefix ending in
  `/*` (every name under it, not the prefix itself), or `*`. Actions from all matching
  patterns add up.
- GET needs `pull`. HEAD needs `pull` or `push` (pushers probe for blobs). PUT, POST,
  PATCH and DELETE, including `…/gc`, need `push`.
- A token without a valid `repositories` claim is still a valid login: it reaches `/v2/`
  and sees an empty catalog, but every repository route returns `403 DENIED`. The old
  whole-registry `capabilities` claim grants nothing.
- `/v2/_catalog` covers both buckets and lists only repositories the token can pull.
  `last` is a repository name.

`JWT_REGISTRY_TOKENS_PUBLIC_KEYS` is a JWKS, `{"keys": [...]}`, of Ed25519 public keys.
Each key's `kid` must be its RFC 7638 SHA-256 thumbprint, and a key with private
material (`d`) is refused. Once the variable is set it is the only way in, even when it
lists no keys: an empty or malformed list refuses every token, and the static
`USERNAME`/`PASSWORD` credentials are not a fallback. Those credentials work only when the
variable is unset; they act as `{"*": capabilities}` and are for bootstrapping only.
`wrangler.jsonc` ships `{"keys":[]}`, so a fresh deployment admits nobody.

### Why Ed25519

Ed25519 was designed by independent cryptographers (Bernstein, Duif, Lange, Schwabe and
Yang). Its curve parameters follow from stated rules rather than unexplained seeds, and
its signatures are deterministic: no per-signature random number can leak the key, which
is how ECDSA keys have been lost in practice. OpenSSH and OpenBSD's signify use it too. NIST later adopted Ed25519 in FIPS 186-5 (2023), but did
not design it. The NIST P-curves (P-256, P-384) are not used here.

### Where the key lives

The private key is an AWS KMS key and never leaves KMS:

- Key spec `ECC_NIST_EDWARDS25519`, key usage `SIGN_VERIFY` ("NIST" is only part of AWS's
  name for the spec).
- Tokens are signed with `ED25519_SHA_512` over the `RAW` message, which is pure Ed25519,
  so KMS returns the standard 64-byte signature of the JWS signing input. KMS signs at most
  4096 bytes, far more than a token.
- `kid` is the RFC 7638 thumbprint of the key's public half, so it is the same wherever it
  is computed.

The KMS key and its key policy are hero-platform's. Whoever may call `kms:Sign` on it can
mint any token, so that permission is granted to as few principals as possible.

```sh
# The JWKS for JWT_REGISTRY_TOKENS_PUBLIC_KEYS (public keys only).
AWS_PROFILE=hero-ci pnpm export-public-jwks alias/makeyourhero-registry-tokens

# A token: KMS signs, the script verifies it against the public key, then prints it.
AWS_PROFILE=hero-ci pnpm mint-token --kms-key-id alias/makeyourhero-registry-tokens \
  --sub mac-mini-1 --ttl-minutes 60 --grant 'internal/*=pull' --grant 'base/*=pull'
```

`--ttl-minutes` is capped at 24 hours. No script reads or writes a private key file.

### Rotating the key

1. Create the new KMS key. Run `export-public-jwks <old key> <new key>` and deploy that JWKS:
   both keys now verify.
2. Mint with the new key from then on (the token endpoint, once it exists, switches its key ID).
3. When the old key's last tokens have expired (at most 24 hours), export the JWKS for the new
   key alone and deploy it. Tokens naming the old `kid` are now refused.
4. Disable the old KMS key; schedule its deletion once nothing refers to it.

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
4. Have KMS sign a registry token (`sub` = WorkOS user ID, `exp` ≤ 1 hour) through the same
   `KmsEd25519Signer` the mint script uses. The endpoint's IAM principal is allowed only
   `kms:Sign` and `kms:GetPublicKey` on that one key; it holds no private key and cannot
   change the key or its policy. Return `{ "token": "…", "expires_in": 3600 }`.

Clients then use that token as the Basic-auth password, as above.

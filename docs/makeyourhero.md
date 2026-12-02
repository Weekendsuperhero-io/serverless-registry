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
- `typ` must be `JWT`. `exp`, `aud` and `iat` are required. `exp` is enforced to the
  second; a 30-second clock tolerance applies only to `nbf` and to `iat` being ahead.
- `exp - iat` may not exceed 24 hours if any grant includes `push`, or 30 days for a
  pull-only token (see "How long a token may live").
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
material (`d`) is refused. Once the variable is set, registry tokens (and WorkOS logins,
if configured) are the only way in, even when it lists no keys: an empty or malformed list
refuses every registry token, and the static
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
AWS_PROFILE=hero-ci bun export-public-jwks alias/hero-registry-signing

# An admin token: KMS signs, the script verifies it against the public key, then prints it.
AWS_PROFILE=hero-ci bun mint-token --kms-key-id alias/hero-registry-signing \
  --sub admin --ttl-minutes 60 --grant 'internal/*=pull,push'
```

No script reads or writes a private key file.

The repository uses Bun throughout (local scripts, CI and Workers Builds): run `bun install --frozen-lockfile` once, then the commands above. `bunfig.toml` refuses packages published in the last 24 hours, except Cloudflare's own.

### How long a token may live

| Token                        | Grants                        | Longest lifetime                     |
| ---------------------------- | ----------------------------- | ------------------------------------ |
| Admin or CI push             | anything that includes `push` | 24 hours (`--ttl-minutes`, max 1440) |
| Machine token (a runner Mac) | pull only                     | 30 days (`--ttl-days`, max 30)       |

The Worker enforces the same ceiling on every Ed25519 token: it requires `iat` (not in the
future) and refuses a token whose `exp - iat` exceeds 24 hours when any grant includes push,
or 30 days otherwise. A token minted elsewhere with a longer life is refused even though its
signature is good.

Machine tokens: pull-only, at most 30 days, **one per Mac** (`--sub` names the Mac), rotated
by minting a new one before the old expires:

```sh
AWS_PROFILE=hero-ci bun mint-token --kms-key-id alias/hero-registry-signing \
  --sub mac-mini-1 --ttl-days 30 --grant 'internal/*=pull' --grant 'base/*=pull'
```

A single token cannot be revoked before it expires. Revoking every token at once means
rotating the key: remove the old `kid` from `JWT_REGISTRY_TOKENS_PUBLIC_KEYS` and deploy (see
below), then re-mint the machine tokens with the new key.

### Rotating the key

1. Create the new KMS key. Run `export-public-jwks <old key> <new key>` and deploy that JWKS:
   both keys now verify.
2. Mint with the new key from then on, and re-mint each Mac's machine token.
3. When the old key's last tokens have expired (up to 30 days for machine tokens), export the
   JWKS for the new key alone and deploy it; to cut them off at once, deploy it immediately.
   Tokens naming the old `kid` are then refused.
4. Disable the old KMS key; schedule its deletion once nothing refers to it.

## Logging in

The registry reads the token from `Authorization: Bearer <token>`, or from HTTP Basic auth
where the username is ignored and the password is the token. Unauthenticated requests get
`401` with `WWW-Authenticate: Basic`. It does not implement the Bearer token-realm flow.

- Docker: `docker login registry.makeyourhero.com -u token -p "$JWT"`.
- Tart: `TART_REGISTRY_USERNAME=token TART_REGISTRY_PASSWORD="$JWT" tart pull …`, or a
  Docker credential helper.
- SideKick: send `Authorization: Bearer <token>` (or Basic) on every registry request. Its
  `OCI.authenticate()` currently asks a Bearer realm anonymously, so it needs this change.

The token is either a registry token (Ed25519, above) or a user's WorkOS access token
(below). The Worker reads the token's `iss` only to pick a verifier; each verifier accepts
only its own algorithm and keys, so a token claiming the other's issuer is refused.

## WorkOS logins (users)

Users never get a registry token: SideKick sends the user's WorkOS AuthKit access token and
the Worker verifies it itself, so there is no KMS signature per user.

Confirmed 2026-12-02 against WorkOS's docs ("Sessions": validate the access token with the
JWKS from `https://api.workos.com/user_management/<clientId>/.well-known/openid-configuration`,
check `iss` exactly and bind with `client_id`, since AuthKit tokens carry no `aud`) and a live
discovery document: `issuer` is `https://api.workos.com/user_management/<clientId>`,
`jwks_uri` is `https://api.workos.com/sso/jwks/<clientId>`, keys are RSA with `alg` RS256.

The Worker accepts a WorkOS token only when: `alg` is RS256 (nothing else), no header picks
the key (`jwk`, `jku`, `x5u`, `x5c`, `x5t`), the signature verifies against WorkOS's JWKS
(fetched and cached per isolate), `iss` equals the configured issuer exactly, `client_id`
equals `WORKOS_CLIENT_ID`, `exp` has not passed, and, if `WORKOS_ALLOWED_ORG_IDS` is set,
`org_id` is one of them.

| Var                                 | Default                                             | Meaning                                                                                      |
| ----------------------------------- | --------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `WORKOS_CLIENT_ID`                  | empty                                               | Empty turns WorkOS logins off (they are refused)                                             |
| `WORKOS_ISSUER`                     | `https://api.workos.com/user_management/<clientId>` | Set it with a custom auth domain                                                             |
| `WORKOS_JWKS_URL`                   | `https://api.workos.com/sso/jwks/<clientId>`        | Set it with a custom auth domain                                                             |
| `REGISTRY_WORKOS_PERMISSION_GRANTS` | `{}`                                                | JSON: WorkOS permission -> grants, e.g. `{"registry:recipes:pull": {"recipes/*": ["pull"]}}` |
| `WORKOS_NAMESPACES`                 | `base,recipes`                                      | Namespaces a WorkOS login may ever reach                                                     |
| `WORKOS_ALLOWED_ORG_IDS`            | empty                                               | Comma-separated organization ids; empty allows any                                           |

**The ceiling is in code, not configuration.** Whatever the mapping says, a WorkOS login gets
`pull` only, and only on patterns inside `WORKOS_NAMESPACES` minus every internal namespace.
`push`, `internal/…` and `*` are stripped. Permissions the mapping doesn't name grant nothing.
A malformed mapping refuses every WorkOS login.

## Presigned blob downloads

An authorized `GET /v2/<name>/blobs/<digest>` for a repository in the public bucket answers
`307 Temporary Redirect` to a presigned GET URL on R2's S3 endpoint
(`https://<account>.r2.cloudflarestorage.com/makeyourhero-registry/<key>`), valid for
`PRESIGNED_URL_TTL_SECONDS` (default 300, clamped to 60..900), with `Cache-Control: no-store`
and `Docker-Content-Digest`. The bytes then come straight from R2, not through the Worker.

- The URL is signed (SigV4, HMAC-SHA256) inside the Worker: no network call and no cost per
  URL. It carries no registry credential, and anyone holding it can download that one blob
  until it expires, so lifetimes stay short.
- The key is the blob's real object key: cross-repository mounts are followed to the object
  they link to. A blob that isn't stored here is not redirected (404 as before).
- `internal/` blobs always stream through the Worker, never a URL.
- Range requests work: the presigned URL signs only the host, so clients may add `Range`.
- Clients must not forward the registry's `Authorization` header to the R2 host when they
  follow the redirect. Docker drops it on a cross-host redirect; SideKick must strip it.

Settings (all four, or presigning is off and blobs stream as before):

| Name                      | Kind   | Value                                                     |
| ------------------------- | ------ | --------------------------------------------------------- |
| `R2_ACCOUNT_ID`           | var    | the Cloudflare account id                                 |
| `R2_REGISTRY_BUCKET_NAME` | var    | `makeyourhero-registry` (the `REGISTRY` binding's bucket) |
| `R2_ACCESS_KEY_ID`        | secret | from an R2 API token that can only read that bucket       |
| `R2_SECRET_ACCESS_KEY`    | secret | its secret access key                                     |

To create the token: Cloudflare dashboard → R2 → Manage API tokens → Create API token →
permission **Object Read only**, applied to the bucket `makeyourhero-registry` only (never the
internal bucket). Then:

```sh
bunx wrangler secret put R2_ACCESS_KEY_ID --env production
bunx wrangler secret put R2_SECRET_ACCESS_KEY --env production
```

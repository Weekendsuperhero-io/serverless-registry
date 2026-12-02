import { AwsV4Signer } from "aws4fetch";
import type { Env } from "..";

/**
 * Short-lived presigned GET URLs for objects in the REGISTRY bucket, on R2's S3 endpoint.
 * Signing is SigV4 (HMAC-SHA256) inside the Worker with an R2 API token that may only
 * read that bucket: no network call and no per-URL cost.
 */
export const DEFAULT_PRESIGN_TTL_SECONDS = 300;
export const MIN_PRESIGN_TTL_SECONDS = 60;
export const MAX_PRESIGN_TTL_SECONDS = 900;

export type PresignConfig = {
  accountId: string;
  bucket: string;
  accessKeyId: string;
  secretAccessKey: string;
  ttlSeconds: number;
};

/** The configured lifetime, clamped to 60..900 seconds; 300 when unset or unreadable. */
export function presignTtlSeconds(raw: string | undefined): number {
  const value = Number(raw);
  if (raw === undefined || raw.trim() === "" || !Number.isFinite(value)) {
    return DEFAULT_PRESIGN_TTL_SECONDS;
  }
  return Math.min(MAX_PRESIGN_TTL_SECONDS, Math.max(MIN_PRESIGN_TTL_SECONDS, Math.floor(value)));
}

/** Undefined, so blobs keep streaming through the Worker, unless all four settings are present. */
export function presignConfigFromEnv(env: Env): PresignConfig | undefined {
  const accountId = env.R2_ACCOUNT_ID?.trim();
  const bucket = env.R2_REGISTRY_BUCKET_NAME?.trim();
  const accessKeyId = env.R2_ACCESS_KEY_ID?.trim();
  const secretAccessKey = env.R2_SECRET_ACCESS_KEY?.trim();
  if (!accountId || !bucket || !accessKeyId || !secretAccessKey) {
    return undefined;
  }
  return {
    accountId,
    bucket,
    accessKeyId,
    secretAccessKey,
    ttlSeconds: presignTtlSeconds(env.PRESIGNED_URL_TTL_SECONDS),
  };
}

/** `https://<account>.r2.cloudflarestorage.com/<bucket>/<key>`, the key encoded per path segment. */
export function r2ObjectUrl(config: Pick<PresignConfig, "accountId" | "bucket">, key: string): URL {
  const path = [config.bucket, ...key.split("/")].map(encodeURIComponent).join("/");
  return new URL(`https://${config.accountId}.r2.cloudflarestorage.com/${path}`);
}

/** A SigV4 query-presigned GET of `url` that expires after `expiresSeconds`. */
export async function presignGetUrl(options: {
  url: URL;
  accessKeyId: string;
  secretAccessKey: string;
  region: string;
  expiresSeconds: number;
  /** `YYYYMMDDTHHMMSSZ`; defaults to now. For test vectors. */
  datetime?: string;
}): Promise<string> {
  const url = new URL(options.url);
  url.searchParams.set("X-Amz-Expires", String(options.expiresSeconds));
  const signer = new AwsV4Signer({
    url: url.toString(),
    method: "GET",
    accessKeyId: options.accessKeyId,
    secretAccessKey: options.secretAccessKey,
    service: "s3",
    region: options.region,
    signQuery: true,
    datetime: options.datetime,
  });
  return (await signer.sign()).url.toString();
}

/** A presigned R2 GET for `key` in the configured bucket. R2's SigV4 region is "auto". */
export function presignR2Object(config: PresignConfig, key: string): Promise<string> {
  return presignGetUrl({
    url: r2ObjectUrl(config, key),
    accessKeyId: config.accessKeyId,
    secretAccessKey: config.secretAccessKey,
    region: "auto",
    expiresSeconds: config.ttlSeconds,
  });
}

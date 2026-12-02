// Adapts the AWS SDK's KMS client to KmsApi (src/tokens/kms-signer.ts). Only scripts
// import this file, so the SDK never reaches the Worker bundle. Credentials come from
// the default chain: run the scripts with AWS_PROFILE=hero-ci.
import { GetPublicKeyCommand, KMSClient, SignCommand } from "@aws-sdk/client-kms";
import type { KmsApi } from "../../src/tokens/kms-signer.ts";

export function awsKms(region: string): KmsApi {
  const client = new KMSClient({ region });
  return {
    getPublicKey: (input) => client.send(new GetPublicKeyCommand(input)),
    sign: (input) => client.send(new SignCommand(input)),
  };
}

const jsonHeaders = { "content-type": "application/json;charset=UTF-8" };

function ociError(status: number, code: string, message: string): Response {
  return new Response(JSON.stringify({ errors: [{ code, message, detail: null }] }), {
    status,
    headers: jsonHeaders,
  });
}

/** The token is valid but does not grant this action on this repository. */
export function deniedResponse(message: string): Response {
  return ociError(403, "DENIED", message);
}

/** The repository name breaks the OCI name grammar. */
export function nameInvalidResponse(name: string): Response {
  return ociError(400, "NAME_INVALID", `invalid repository name ${JSON.stringify(name)}`);
}

/** No registry route matches; nothing is dispatched. */
export function unsupportedResponse(): Response {
  return ociError(404, "UNSUPPORTED", "the operation is unsupported");
}

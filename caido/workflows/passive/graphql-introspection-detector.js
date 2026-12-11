/**
 * ============================================================================
 *  PASSIVE WORKFLOW — GraphQL Introspection Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Flags GraphQL endpoints and, more importantly, responses that reveal the
 *    schema via introspection (__schema / __type). Public introspection hands an
 *    attacker a full map of the API — it should be OFF in production.
 *
 *  HOW TO RUN  (PASSIVE)
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;
  const path = (request.getPath() || "").toLowerCase();
  const bodyStr = (o) => { try { const b = o && o.getBody && o.getBody(); if (!b) return ""; if (b.toText) return b.toText(); if (b.toRaw) return sdk.asString(b.toRaw()); return sdk.asString(b); } catch (e) { return ""; } };
  const body = bodyStr(response);

  const looksGraphQL = path.includes("graphql") || body.includes('"data"') && body.includes('"__schema"');
  const introspection = body.includes('"__schema"') || body.includes('"queryType"') || body.includes('"__type"');
  if (!introspection && !looksGraphQL) return;
  if (!introspection) return; // endpoint only, not a leak — stay quiet

  sdk.console.log(`[GraphQL] introspection exposed at ${request.getPath()}`);
  await sdk.findings.create({
    title: "GraphQL introspection enabled",
    description: `The GraphQL endpoint ${request.getMethod()} ${request.getPath()} (${request.getHost()}) returned schema introspection data (__schema/__type). This maps the whole API for an attacker.\n\nNext: enumerate types/mutations, test field-level auth (BOLA), batching and nested-query DoS. Fix: disable introspection in production. See the GraphQL explainer.`,
    reporter: "Passive: GraphQL Introspection Detector",
    request: request,
  });
}

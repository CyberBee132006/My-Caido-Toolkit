/**
 * ============================================================================
 *  ACTIVE WORKFLOW — GraphQL Introspection Prober
 * ============================================================================
 *  WHAT IT DOES
 *    Sends a full introspection query to the selected (GraphQL) endpoint. If the
 *    schema comes back, introspection is enabled — it hands you every type,
 *    query and mutation to attack (BOLA, injection, DoS).
 *
 *  HOW TO RUN  (ACTIVE — right-click a request to /graphql)
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) { sdk.console.log("no request"); return; }
  const bodyStr = (b) => { try { if (b && b.toText) return b.toText(); if (b && b.toRaw) return sdk.asString(b.toRaw()); return b ? sdk.asString(b) : ""; } catch (e) { return ""; } };
  const introspection = JSON.stringify({ query: "query{__schema{queryType{name} types{name kind fields{name}}}}" });
  const spec = request.toSpec();
  try { spec.setMethod("POST"); } catch (e) {}
  try { spec.setHeader("Content-Type", "application/json"); } catch (e) {}
  try { spec.setBody(introspection); } catch (e) { sdk.console.log("GraphQL: setBody failed"); return; }
  let res; try { res = await sdk.requests.send(spec); } catch (e) { sdk.console.log("GraphQL: send failed"); return; }
  const body = bodyStr(res.response.getBody());
  if (body && (body.indexOf("__schema") !== -1 || body.indexOf("\"queryType\"") !== -1 || body.indexOf("\"types\"") !== -1)) {
    sdk.console.log(`[GraphQL] introspection enabled at ${request.getPath()}`);
    await sdk.findings.create({ title: "GraphQL introspection enabled (active)", description: `POSTing an introspection query to ${request.getPath()} (${request.getHost()}) returned the schema. Enumerate every type/query/mutation, then test field-level authorization (BOLA), injection in resolvers, query batching and deeply-nested-query DoS. Fix: disable introspection in production. See the GraphQL explainer + payloads/graphql/.`, reporter: "Active: GraphQL Introspection", request: res.request });
  } else {
    sdk.console.log("GraphQL: introspection not returned (disabled, not GraphQL, or needs auth).");
  }
}

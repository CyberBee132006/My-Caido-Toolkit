/**
 * ============================================================================
 *  ACTIVE WORKFLOW — GraphQL Batching & Alias Abuse Prober
 * ============================================================================
 *  WHAT IT DOES
 *    GraphQL endpoints that look rate-limited at the HTTP layer are often NOT
 *    limited per-operation: you can pack many operations into ONE request using
 *    query batching (a JSON array of operations) or field aliases (the same
 *    mutation requested many times under different alias names). Attackers use
 *    this to brute-force OTPs/logins/coupons and to amplify cost (DoS).
 *
 *    This takes a GraphQL request (right-click one hitting /graphql) and sends:
 *      1) an ARRAY-batched request with the same operation repeated N times, and
 *      2) an ALIAS-batched single operation requesting the field N times,
 *    then flags it if the server honours the batch (2xx with multiple results)
 *    — i.e. one HTTP request did N operations' worth of work.
 *
 *  HOW TO RUN
 *    Right-click a GraphQL POST -> Run workflow -> GraphQL Batching Prober.
 *
 *  SAFETY
 *    Sends a small batch (N=5) of the SAME operation already in the request, to
 *    an authorised target only. It does not invent mutations.
 *
 *  @param {HttpInput} input  - { request }
 *  @param {SDK} sdk
 *  @returns {Promise<void>}
 */
export async function run({ request }, sdk) {
  if (!request) return;
  const N = 5;

  const bodyStr = (function (b) {
    if (!b) return "";
    try { if (typeof b.toText === "function") return b.toText(); } catch (e) {}
    try { if (typeof b.toRaw === "function") return sdk.asString(b.toRaw()); } catch (e) {}
    try { return sdk.asString(b); } catch (e) {}
    return "";
  })(request.getBody());

  if (!/query|mutation|\{/.test(bodyStr)) {
    sdk.console.log("GraphQL Batching: body doesn't look like GraphQL; skipping.");
    return;
  }

  // Parse the operation out of the JSON {"query": "...", "variables": {...}}.
  let op = null, variables = undefined;
  try {
    const j = JSON.parse(bodyStr);
    op = j.query; variables = j.variables;
  } catch (e) {
    // Raw GraphQL body (not JSON-wrapped).
    op = bodyStr;
  }
  if (!op) { sdk.console.log("GraphQL Batching: no query found."); return; }

  // Build the two batched bodies.
  const arrayBatch = JSON.stringify(
    Array.from({ length: N }, () => ({ query: op, variables }))
  );

  async function sendBody(newBody, label) {
    const spec = request.toSpec();
    spec.setBody(newBody);
    try {
      const res = await sdk.requests.send(spec);
      const code = res.response.getCode();
      const rb = (function (b) {
        try { if (typeof b.toText === "function") return b.toText(); } catch (e) {}
        try { return sdk.asString(b.toRaw()); } catch (e) {}
        return "";
      })(res.response.getBody());
      // Count result objects: array batch => N top-level "data" keys.
      const dataHits = (rb.match(/"data"/g) || []).length;
      const errAll = /batch|not allowed|disabled/i.test(rb);
      return { label, code, dataHits, errAll, len: rb.length };
    } catch (e) {
      return { label, code: 0, dataHits: 0, errAll: false, len: 0, err: String(e) };
    }
  }

  const r1 = await sendBody(arrayBatch, "array-batch");

  // Alias batch only if we can safely rewrite a top-level query (best-effort).
  let r2 = null;
  const m = op.match(/^\s*(query|mutation)?\s*[\w$()\s,:]*\{\s*([\s\S]+)\}\s*$/);
  if (m) {
    const inner = m[2].trim();
    const aliased = Array.from({ length: N }, (_, i) => `a${i}: ${inner}`).join("\n");
    const aliasOp = `${m[1] || "query"} { ${aliased} }`;
    r2 = await sendBody(JSON.stringify({ query: aliasOp, variables }), "alias-batch");
  }

  const findings = [];
  if (r1.code >= 200 && r1.code < 300 && r1.dataHits >= 2 && !r1.errAll) {
    findings.push(`Array batching honoured: one request returned ${r1.dataHits} results (status ${r1.code}).`);
  }
  if (r2 && r2.code >= 200 && r2.code < 300 && r2.dataHits >= 1 && !r2.errAll) {
    findings.push(`Alias batching honoured: ${N} aliased copies accepted (status ${r2.code}).`);
  }

  if (findings.length) {
    await sdk.findings.create({
      title: "GraphQL batching allowed (rate-limit / cost amplification risk)",
      description:
        "This GraphQL endpoint processed a multi-operation batch in a single HTTP request:\n\n" +
        findings.map((f) => "  - " + f).join("\n") +
        "\n\nImpact: per-request rate limits can be bypassed (OTP/login/coupon brute force) and " +
        "server cost amplified. Confirm by batching a sensitive mutation (e.g. login) and checking " +
        "all attempts are processed.\nAuthorized testing only.",
      reporter: "GraphQL Batching Prober",
      request: request,
      dedupeKey: "gqlbatch|" + (request.getPath() || ""),
    });
  } else {
    sdk.console.log("GraphQL Batching: endpoint appears to reject/limit batches.");
  }
}

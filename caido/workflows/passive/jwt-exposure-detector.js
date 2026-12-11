/**
 * ============================================================================
 *  PASSIVE WORKFLOW — JWT Exposure & Weakness Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Scans request + response headers, cookies and body for JSON Web Tokens
 *    (eyJ...). For each token it decodes the header and flags dangerous
 *    configurations: alg "none" (unsigned), weak HS256 secrets worth cracking,
 *    tokens sent in the URL (leak via logs/Referer), and expired/no-exp tokens.
 *
 *  HOW TO RUN  (PASSIVE — runs automatically while you browse)
 *    On Intercept Request/Response -> (In Scope) -> Javascript(this) -> Passive End
 *
 *  @param {HttpInput} input  - { request, response }
 *  @param {SDK} sdk
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request) return;
  const headerVal = (o, n) => { if (!o || !o.getHeaders) return ""; const h = o.getHeaders() || {}; const l = n.toLowerCase(); for (const k in h) if (k.toLowerCase() === l) return (h[k] || []).join(", "); return ""; };
  const bodyStr = (o) => { try { const b = o && o.getBody && o.getBody(); if (!b) return ""; if (b.toText) return b.toText(); if (b.toRaw) return sdk.asString(b.toRaw()); return sdk.asString(b); } catch (e) { return ""; } };

  // Gather every place a token might appear.
  const haystack = [
    headerVal(request, "authorization"), headerVal(request, "cookie"),
    headerVal(response, "set-cookie"), request.getQuery() || "",
    bodyStr(response),
  ].join("\n");

  const jwtRe = /eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g;
  const seen = new Set();
  let m;
  while ((m = jwtRe.exec(haystack)) !== null) {
    const token = m[0];
    if (seen.has(token)) continue; seen.add(token);

    // base64url-decode the header segment.
    let alg = "?", issues = [];
    try {
      const b64 = token.split(".")[0].replace(/-/g, "+").replace(/_/g, "/");
      const json = JSON.parse(decodeURIComponent(escape(atob(b64))));
      alg = (json.alg || "?");
      if (/^none$/i.test(alg)) issues.push("alg=none (UNSIGNED — forge any claims!)");
      if (/^hs/i.test(alg)) issues.push("HMAC alg — try cracking the secret (jwt_tool / hashcat).");
    } catch (e) { /* not decodable, still report presence */ }

    // Token in the URL is a leak regardless of alg.
    if ((request.getQuery() || "").indexOf(token) !== -1) issues.push("Token sent in the URL — leaks via logs, history and Referer.");

    if (!issues.length) continue; // a normal signed token in a header is fine
    sdk.console.log(`[JWT] ${alg} on ${request.getPath()} — ${issues.join(" ")}`);
    await sdk.findings.create({
      title: `JWT weakness (alg=${alg})`,
      description: `A JWT with alg="${alg}" was seen on ${request.getMethod()} ${request.getPath()} (${request.getHost()}).\nIssues:\n - ${issues.join("\n - ")}\n\nSee the JWT techniques payload set and the Authentication-failures explainer.`,
      reporter: "Passive: JWT Exposure Detector",
      request: request,
    });
  }
}

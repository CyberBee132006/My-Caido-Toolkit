/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Risky HTTP Methods Advertised
 * ============================================================================
 *  WHAT IT DOES
 *    Reads the Allow / Access-Control-Allow-Methods headers and flags risky
 *    methods the server advertises: TRACE (XST), PUT/DELETE (write), PATCH,
 *    CONNECT. Follow up with the active HTTP Method Tamper prober.
 *
 *  HOW TO RUN  (PASSIVE)
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;
  const headerVal = (o, n) => { const h = (o.getHeaders && o.getHeaders()) || {}; const l = n.toLowerCase(); for (const k in h) if (k.toLowerCase() === l) return (h[k] || []).join(", "); return ""; };
  const allow = ((headerVal(response, "allow") || "") + "," + (headerVal(response, "access-control-allow-methods") || "")).toUpperCase();
  if (!allow.trim().replace(/,/g, "")) return;
  const risky = ["TRACE", "TRACK", "PUT", "DELETE", "PATCH", "CONNECT"].filter((meth) => allow.includes(meth));
  if (!risky.length) return;
  sdk.console.log(`[Methods] ${request.getPath()} advertises: ${risky.join(", ")}`);
  await sdk.findings.create({
    title: `Risky HTTP methods advertised (${risky.join(", ")})`,
    description: `${request.getPath()} (${request.getHost()}) advertises: ${risky.join(", ")} (Allow / ACAM header).\n - TRACE/TRACK -> Cross-Site Tracing (XST).\n - PUT/DELETE/PATCH -> possible unauthenticated write.\n\nConfirm with the active "HTTP Method Tamper" prober. Fix: disable methods the app does not need. (CWE-16)`,
    reporter: "Passive: HTTP Methods Advertised",
    request: request,
  });
}

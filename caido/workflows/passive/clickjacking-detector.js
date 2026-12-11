/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Clickjacking (framing) Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Flags HTML pages that can be framed by any site: no X-Frame-Options AND no
 *    CSP frame-ancestors. Sensitive, state-changing pages are the ones that
 *    matter (login, transfer, settings).
 *
 *  HOW TO RUN  (PASSIVE)
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;
  const headerVal = (o, n) => { const h = (o.getHeaders && o.getHeaders()) || {}; const l = n.toLowerCase(); for (const k in h) if (k.toLowerCase() === l) return (h[k] || []).join(", "); return ""; };
  if (!(headerVal(response, "content-type") || "").toLowerCase().includes("text/html")) return;
  if (response.getCode() < 200 || response.getCode() >= 400) return;
  const xfo = (headerVal(response, "x-frame-options") || "").toLowerCase();
  const csp = (headerVal(response, "content-security-policy") || "").toLowerCase();
  if (xfo.includes("deny") || xfo.includes("sameorigin") || csp.includes("frame-ancestors")) return;
  sdk.console.log(`[Clickjacking] framable: ${request.getPath()}`);
  await sdk.findings.create({
    title: "Page is framable (clickjacking)",
    description: `${request.getPath()} (${request.getHost()}) sets neither X-Frame-Options nor CSP frame-ancestors, so any site can frame it. If it has clickable sensitive actions, it is clickjackable.\n\nFix: Content-Security-Policy: frame-ancestors 'self' (or 'none'). (CWE-1021)`,
    reporter: "Passive: Clickjacking Detector",
    request: request,
  });
}

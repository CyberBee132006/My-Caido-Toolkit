/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Cacheable Sensitive Response Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Flags responses that look sensitive (auth'd, contain tokens/PII, or are
 *    JSON API data) but are missing Cache-Control: no-store / private. These can
 *    be stored by shared caches/CDNs and served to the wrong user, or sit in the
 *    browser/back button on shared machines.
 *
 *  HOW TO RUN  (PASSIVE)
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;
  if (response.getCode() < 200 || response.getCode() >= 300) return;
  const headerVal = (o, n) => { const h = (o.getHeaders && o.getHeaders()) || {}; const l = n.toLowerCase(); for (const k in h) if (k.toLowerCase() === l) return (h[k] || []).join(", "); return ""; };
  const cc = (headerVal(response, "cache-control") || "").toLowerCase();
  const sensitive = !!headerVal(request, "authorization") || !!headerVal(request, "cookie") || (headerVal(response, "content-type") || "").includes("application/json");
  if (!sensitive) return;
  if (cc.includes("no-store") || cc.includes("private")) return; // correctly protected
  // skip obviously static assets
  if (/\.(css|js|png|jpg|jpeg|gif|svg|ico|woff2?|map)(\?|$)/i.test(request.getPath() || "")) return;

  sdk.console.log(`[Cacheable] sensitive response not no-store: ${request.getPath()}`);
  await sdk.findings.create({
    title: "Sensitive response is cacheable (no no-store/private)",
    description: `${request.getMethod()} ${request.getPath()} (${request.getHost()}) looks sensitive (authenticated or JSON data) but Cache-Control is "${cc || "(absent)"}" — not no-store/private.\n\nShared caches/CDNs may store and mis-serve it; browsers keep it for the back button. Fix: Cache-Control: no-store on all sensitive/authenticated responses. (CWE-525)`,
    reporter: "Passive: Cacheable Sensitive Response",
    request: request,
  });
}

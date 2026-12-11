/**
 * ============================================================================
 *  PASSIVE WORKFLOW — HSTS Weakness Detector
 * ============================================================================
 *  WHAT IT DOES
 *    On HTTPS responses, checks Strict-Transport-Security for weaknesses:
 *    missing entirely, short max-age (< 6 months), no includeSubDomains, or no
 *    preload. Weak HSTS leaves users open to SSL-strip / downgrade. Covers OWASP
 *    HSTS + Transport Layer Protection.
 *
 *  HOW TO RUN  (PASSIVE)  On Intercept Response -> In Scope -> Javascript -> Passive End
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;
  if (request.getTls && request.getTls() === false) return; // HSTS only meaningful over HTTPS
  const headerVal = (o, n) => { const h = (o.getHeaders && o.getHeaders()) || {}; const l = n.toLowerCase(); for (const k in h) if (k.toLowerCase() === l) return (h[k] || []).join(", "); return ""; };
  const ctype = (headerVal(response, "content-type") || "").toLowerCase();
  if (!ctype.includes("text/html")) return; // flag on pages, not every asset
  const hsts = (headerVal(response, "strict-transport-security") || "").toLowerCase();
  const issues = [];
  if (!hsts) issues.push("no Strict-Transport-Security header — SSL-strip / downgrade possible.");
  else {
    const m = /max-age\s*=\s*(\d+)/.exec(hsts);
    const age = m ? parseInt(m[1], 10) : 0;
    if (age < 15552000) issues.push(`max-age=${age} is under 6 months (recommend >= 31536000).`);
    if (!hsts.includes("includesubdomains")) issues.push("no includeSubDomains — sub-hosts unprotected.");
    if (!hsts.includes("preload")) issues.push("no preload — first visit still interceptable.");
  }
  if (!issues.length) return;
  sdk.console.log(`[HSTS] ${request.getPath()}: ${issues.length} issue(s)`);
  await sdk.findings.create({ title: `Weak/absent HSTS (${issues.length})`, description: `${request.getPath()} (${request.getHost()}):\n - ${issues.join("\n - ")}\n\nFix: Strict-Transport-Security: max-age=63072000; includeSubDomains; preload. See the Security-Misconfiguration explainer.`, reporter: "Passive: HSTS Weakness", request: request });
}

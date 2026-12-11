/**
 * ============================================================================
 *  PASSIVE WORKFLOW — CSP Weakness Analyzer
 * ============================================================================
 *  WHAT IT DOES
 *    When a Content-Security-Policy IS present, checks it for weaknesses that
 *    let XSS through anyway: 'unsafe-inline', 'unsafe-eval', wildcard sources,
 *    missing object-src/base-uri, or data: in script-src.
 *
 *  HOW TO RUN  (PASSIVE)
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;
  const headerVal = (o, n) => { const h = (o.getHeaders && o.getHeaders()) || {}; const l = n.toLowerCase(); for (const k in h) if (k.toLowerCase() === l) return (h[k] || []).join(", "); return ""; };
  const csp = (headerVal(response, "content-security-policy") || "").toLowerCase();
  if (!csp) return; // "missing CSP" is handled by the headers audit
  const issues = [];
  if (csp.includes("'unsafe-inline'")) issues.push("script-src/style-src 'unsafe-inline' — inline XSS runs.");
  if (csp.includes("'unsafe-eval'")) issues.push("'unsafe-eval' — eval/new Function gadgets work.");
  if (/script-src[^;]*\*(?![.\w])/.test(csp) || csp.includes("script-src *")) issues.push("wildcard * in script-src — any host can serve script.");
  if (csp.includes("data:") && /script-src[^;]*data:/.test(csp)) issues.push("data: in script-src — inline data scripts.");
  if (!csp.includes("object-src")) issues.push("no object-src 'none' — plugin/Flash vectors.");
  if (!csp.includes("base-uri")) issues.push("no base-uri — <base> hijack of relative scripts.");
  if (!issues.length) return;
  sdk.console.log(`[CSP] weak policy on ${request.getPath()}: ${issues.length} issue(s)`);
  await sdk.findings.create({
    title: `Weak Content-Security-Policy (${issues.length} issue(s))`,
    description: `The CSP on ${request.getPath()} (${request.getHost()}) is present but weak:\n - ${issues.join("\n - ")}\n\nSee payloads/xss/csp-bypass.txt. Fix: remove unsafe-inline/eval (use nonces/hashes), set object-src 'none' and base-uri 'self', avoid wildcards.`,
    reporter: "Passive: CSP Weakness Analyzer",
    request: request,
  });
}

/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Security Headers Audit
 * ============================================================================
 *  WHAT IT DOES
 *    Inspects HTML responses and reports which important security-related HTTP
 *    response headers are MISSING. Missing headers are not vulnerabilities by
 *    themselves, but they weaken defence-in-depth (e.g. no CSP makes XSS easier
 *    to exploit, no HSTS allows SSL-strip, no X-Frame-Options allows clickjacking).
 *
 *  HOW TO USE
 *    Passive workflow:  On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 *
 *  NOISE CONTROL
 *    Only fires on top-level HTML documents (Content-Type: text/html) with a 2xx
 *    status, so it flags *pages* rather than every image/script/API response.
 *
 *  @param {HttpInput} input  - { request, response }
 *  @param {SDK} sdk          - Caido workflow SDK
 *  @returns {Promise<void>}
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;

  // ---- tiny helpers (inlined because each JS node is a standalone script) ----
  const headerVal = (obj, name) => {
    const headers = (obj.getHeaders && obj.getHeaders()) || {};
    const lower = name.toLowerCase();
    for (const k in headers) if (k.toLowerCase() === lower) return (headers[k] || []).join(", ");
    return undefined;
  };

  // Only audit real HTML pages to avoid flooding Findings on every asset.
  const ctype = (headerVal(response, "content-type") || "").toLowerCase();
  const code = response.getCode();
  if (!ctype.includes("text/html")) return;
  if (code < 200 || code >= 400) return;

  // Headers we expect a security-conscious app to send, with why they matter.
  const expected = {
    "content-security-policy": "No CSP — XSS payloads run with no restriction.",
    "strict-transport-security": "No HSTS — vulnerable to SSL-strip / downgrade.",
    "x-content-type-options": "No 'nosniff' — MIME sniffing can turn uploads into XSS.",
    "x-frame-options": "No X-Frame-Options (and maybe no CSP frame-ancestors) — clickjacking.",
    "referrer-policy": "No Referrer-Policy — URLs/tokens may leak via Referer.",
    "permissions-policy": "No Permissions-Policy — powerful browser features left open.",
  };

  const missing = [];
  for (const h in expected) if (headerVal(response, h) === undefined) missing.push(h);

  // X-Frame-Options is satisfied by CSP 'frame-ancestors' — don't double-report.
  const csp = (headerVal(response, "content-security-policy") || "").toLowerCase();
  if (csp.includes("frame-ancestors")) {
    const i = missing.indexOf("x-frame-options");
    if (i !== -1) missing.splice(i, 1);
  }

  if (missing.length === 0) return; // all good, nothing to report

  const details = missing.map((h) => `  - ${h}: ${expected[h]}`).join("\n");
  sdk.console.log(`[Security Headers] ${request.getMethod()} ${request.getPath()} missing: ${missing.join(", ")}`);

  await sdk.findings.create({
    title: `Missing security headers (${missing.length})`,
    description:
      `The response for ${request.getMethod()} ${request.getPath()} on ${request.getHost()} ` +
      `is missing ${missing.length} recommended security header(s):\n${details}\n\n` +
      `Fix: configure these at the web server / framework / CDN layer. See the ` +
      `"Security Misconfiguration" explainer for exact header values.`,
    reporter: "Passive: Security Headers Audit",
    request: request,
  });
}

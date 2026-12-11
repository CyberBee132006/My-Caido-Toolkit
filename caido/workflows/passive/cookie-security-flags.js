/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Cookie Security Flags
 * ============================================================================
 *  WHAT IT DOES
 *    Inspects Set-Cookie headers and reports cookies missing the Secure,
 *    HttpOnly, or SameSite attributes. Weak cookie flags enable session theft
 *    (no HttpOnly -> stealable via XSS), transport leakage (no Secure), and
 *    CSRF (no SameSite). OWASP: "Identification & Authentication Failures".
 *
 *  NOISE CONTROL
 *    Only fires when a Set-Cookie is actually present. Skips obviously
 *    non-session cookies by name where sensible (consent/analytics), but still
 *    flags anything that looks like a session/auth cookie strictly.
 *
 *  WIRING
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 *
 *  @param {HttpInput} input
 *  @param {SDK} sdk
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;

  // Set-Cookie can appear multiple times -> read the raw array.
  const headers = (response.getHeaders && response.getHeaders()) || {};
  let cookies = [];
  for (const k in headers) if (k.toLowerCase() === "set-cookie") cookies = headers[k] || [];
  if (!cookies.length) return;

  const looksSessiony = (name) =>
    /sess|sid|auth|token|jwt|login|remember|csrf|xsrf/i.test(name);

  const problems = [];
  for (const raw of cookies) {
    const name = (raw.split("=")[0] || "").trim();
    const lower = raw.toLowerCase();
    const missing = [];
    if (!lower.includes("secure")) missing.push("Secure");
    if (!lower.includes("httponly")) missing.push("HttpOnly");
    if (!lower.includes("samesite")) missing.push("SameSite");
    if (missing.length) {
      const sev = looksSessiony(name) ? "⚠ session/auth cookie" : "cookie";
      problems.push(`  - ${sev} "${name}" missing: ${missing.join(", ")}`);
    }
  }

  if (!problems.length) return;
  sdk.console.log(`[Cookies] ${request.getPath()} -> ${problems.length} weak cookie(s)`);

  await sdk.findings.create({
    title: `Cookie(s) missing security flags (${problems.length})`,
    description:
      `Set-Cookie on ${request.getMethod()} ${request.getPath()} (${request.getHost()}):\n` +
      `${problems.join("\n")}\n\n` +
      `Impact: HttpOnly missing -> cookie stealable by XSS; Secure missing -> sent over HTTP; ` +
      `SameSite missing -> CSRF easier. Fix: set Secure; HttpOnly; SameSite=Lax (or Strict) on ` +
      `all session/auth cookies.`,
    reporter: "Passive: Cookie Security Flags",
    request: request,
  });
}

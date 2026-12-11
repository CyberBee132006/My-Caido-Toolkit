/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Session Cookie Prefix / SameSite Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Inspects Set-Cookie for session/auth cookies and flags missing hardening
 *    beyond the basic flags: no __Host-/__Secure- prefix, SameSite=None (or
 *    absent) on a session cookie, and overly broad Domain scoping. Covers OWASP
 *    Session Management + Cookie Theft Mitigation.
 *
 *  HOW TO RUN  (PASSIVE)
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;
  let cookies = [];
  try { const h = response.getHeaders() || {}; for (const k in h) if (k.toLowerCase() === "set-cookie") cookies = cookies.concat(h[k] || []); } catch (e) {}
  if (!cookies.length) return;
  const sidNames = /(sess|sid|session|auth|token|jwt|phpsessid|jsessionid|connect\.sid|csrf)/i;
  const flagged = [];
  for (const c of cookies) {
    const name = (c.split("=")[0] || "").trim();
    if (!sidNames.test(name)) continue;
    const low = c.toLowerCase();
    const probs = [];
    if (!name.startsWith("__Host-") && !name.startsWith("__Secure-")) probs.push("no __Host-/__Secure- prefix");
    if (low.includes("samesite=none")) probs.push("SameSite=None (CSRF/cross-site exposure)");
    else if (!low.includes("samesite=")) probs.push("no SameSite attribute");
    if (/domain=/.test(low)) probs.push("scoped with Domain= (shared across sub-hosts)");
    if (probs.length) flagged.push(`${name}: ${probs.join(", ")}`);
  }
  if (!flagged.length) return;
  sdk.console.log(`[Cookie prefix] ${request.getPath()}: ${flagged.length}`);
  await sdk.findings.create({ title: `Session cookie hardening gaps (${flagged.length})`, description: `Set-Cookie on ${request.getPath()} (${request.getHost()}):\n - ${flagged.join("\n - ")}\n\nFix: name session cookies __Host-… with Secure; HttpOnly; SameSite=Lax/Strict; no Domain. See the Session-Management explainer.`, reporter: "Passive: Cookie Prefix / SameSite", request: request });
}

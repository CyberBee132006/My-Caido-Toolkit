/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Password Field Autocomplete Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Flags password inputs that do NOT disable autocomplete, so browsers (and
 *    shared machines) may store the credential. Low severity but a standard
 *    hygiene finding.
 *
 *  HOW TO RUN  (PASSIVE)
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;
  const headerVal = (o, n) => { const h = (o.getHeaders && o.getHeaders()) || {}; const l = n.toLowerCase(); for (const k in h) if (k.toLowerCase() === l) return (h[k] || []).join(", "); return ""; };
  if (!(headerVal(response, "content-type") || "").toLowerCase().includes("text/html")) return;
  const bodyStr = (o) => { try { const b = o.getBody && o.getBody(); if (!b) return ""; if (b.toText) return b.toText(); if (b.toRaw) return sdk.asString(b.toRaw()); return sdk.asString(b); } catch (e) { return ""; } };
  const body = bodyStr(response);
  const pwRe = /<input\b[^>]*type\s*=\s*["']?password["']?[^>]*>/gi;
  let m, bad = 0;
  while ((m = pwRe.exec(body)) !== null) { if (!/autocomplete\s*=\s*["']?(off|new-password|current-password)/i.test(m[0])) bad++; }
  if (!bad) return;
  sdk.console.log(`[Autocomplete] ${bad} password field(s) without autocomplete off: ${request.getPath()}`);
  await sdk.findings.create({
    title: `Password field with autocomplete enabled (${bad})`,
    description: `${request.getPath()} (${request.getHost()}) has ${bad} password input(s) that do not set autocomplete=off/new-password. On shared devices the browser may store the password.\n\nFix: autocomplete="new-password" (signup/reset) or "current-password" (login) as appropriate. (CWE-200)`,
    reporter: "Passive: Password Autocomplete Detector",
    request: request,
  });
}

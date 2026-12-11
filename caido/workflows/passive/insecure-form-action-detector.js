/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Insecure Form Action Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Flags HTML forms that submit to a plain http:// action (or a login form on
 *    an http page) — credentials/data sent in clear text and MITM-able.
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
  const formRe = /<form\b[^>]*>/gi; let m; const bad = [];
  while ((m = formRe.exec(body)) !== null) {
    const a = /action\s*=\s*["']?(http:\/\/[^"'>\s]+)/i.exec(m[0]);
    if (a) bad.push(a[1]);
  }
  const pageHttp = request.getTls && request.getTls() === false && /type\s*=\s*["']?password/i.test(body);
  if (!bad.length && !pageHttp) return;
  sdk.console.log(`[Form] insecure action on ${request.getPath()}`);
  await sdk.findings.create({
    title: "Form submits over HTTP (clear-text)",
    description: `${request.getPath()} (${request.getHost()}) ${bad.length ? "has a form posting to a plain-HTTP action:\n - " + bad.slice(0,8).join("\n - ") : "serves a password form over HTTP"}.\n\nCredentials/data go in clear text and can be intercepted or altered. Fix: submit over HTTPS; serve the whole page over HTTPS. (CWE-319)`,
    reporter: "Passive: Insecure Form Action",
    request: request,
  });
}

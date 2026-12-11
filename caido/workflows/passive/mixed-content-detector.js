/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Mixed Content Detector
 * ============================================================================
 *  WHAT IT DOES
 *    On an HTTPS page, flags sub-resources loaded over plain HTTP
 *    (script/link/img/iframe src=http://). Active mixed content (scripts) can
 *    be MITM'd to inject code; passive mixed content leaks/strips privacy.
 *
 *  HOW TO RUN  (PASSIVE)
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;
  if (request.getTls && request.getTls() === false) return; // only care on HTTPS pages
  const headerVal = (o, n) => { const h = (o.getHeaders && o.getHeaders()) || {}; const l = n.toLowerCase(); for (const k in h) if (k.toLowerCase() === l) return (h[k] || []).join(", "); return ""; };
  if (!(headerVal(response, "content-type") || "").toLowerCase().includes("text/html")) return;
  const bodyStr = (o) => { try { const b = o.getBody && o.getBody(); if (!b) return ""; if (b.toText) return b.toText(); if (b.toRaw) return sdk.asString(b.toRaw()); return sdk.asString(b); } catch (e) { return ""; } };
  const body = bodyStr(response);

  const re = /(?:src|href)\s*=\s*["']?(http:\/\/[^"'>\s]+)/gi;
  const urls = new Set(); let m;
  while ((m = re.exec(body)) !== null && urls.size < 12) {
    // ignore http:// that is actually inside an xmlns or a comment-ish attribute
    urls.add(m[1]);
  }
  if (!urls.size) return;
  sdk.console.log(`[Mixed Content] ${request.getPath()} loads ${urls.size} http:// resource(s)`);
  await sdk.findings.create({
    title: `Mixed content — ${urls.size} HTTP resource(s) on an HTTPS page`,
    description: `${request.getPath()} (${request.getHost()}) is served over HTTPS but loads resources over plain HTTP:\n - ${[...urls].slice(0, 12).join("\n - ")}\n\nActive mixed content (scripts) is MITM-injectable. Fix: load all sub-resources over HTTPS and add upgrade-insecure-requests to the CSP. (CWE-311)`,
    reporter: "Passive: Mixed Content Detector",
    request: request,
  });
}

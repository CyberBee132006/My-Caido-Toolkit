/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Subresource Integrity (SRI) Missing Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Flags <script>/<link> that load from a THIRD-PARTY origin without an
 *    integrity= (SRI) attribute. If that CDN/host is compromised, arbitrary code
 *    runs on your page. Covers OWASP Third-Party JavaScript Management.
 *
 *  HOW TO RUN  (PASSIVE)
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;
  const headerVal = (o, n) => { const h = (o.getHeaders && o.getHeaders()) || {}; const l = n.toLowerCase(); for (const k in h) if (k.toLowerCase() === l) return (h[k] || []).join(", "); return ""; };
  if (!(headerVal(response, "content-type") || "").toLowerCase().includes("text/html")) return;
  const bodyStr = (o) => { try { const b = o.getBody && o.getBody(); if (!b) return ""; if (b.toText) return b.toText(); if (b.toRaw) return sdk.asString(b.toRaw()); return sdk.asString(b); } catch (e) { return ""; } };
  const body = bodyStr(response);
  const host = request.getHost() || "";
  const tagRe = /<(script|link)\b[^>]*>/gi;
  let m; const bad = new Set();
  while ((m = tagRe.exec(body)) !== null && bad.size < 12) {
    const tag = m[0];
    const srcm = /(?:src|href)\s*=\s*["']?(https?:\/\/[^"'>\s]+)/i.exec(tag);
    if (!srcm) continue;
    const url = srcm[1];
    // third-party only, and only script-ish link rel=stylesheet/preload
    let urlHost = ""; try { urlHost = url.split("/")[2] || ""; } catch (e) {}
    if (!urlHost || urlHost === host) continue;
    if (/<link/i.test(tag) && !/rel\s*=\s*["']?(stylesheet|preload|modulepreload)/i.test(tag)) continue;
    if (/integrity\s*=/.test(tag)) continue;
    bad.add(url);
  }
  if (!bad.size) return;
  sdk.console.log(`[SRI] ${request.getPath()}: ${bad.size} third-party resource(s) without integrity`);
  await sdk.findings.create({ title: `Third-party resources without SRI (${bad.size})`, description: `${request.getPath()} (${host}) loads third-party script/style without Subresource Integrity:\n - ${[...bad].join("\n - ")}\n\nIf that origin is compromised, attacker JS runs in your page (supply-chain/Magecart). Fix: add integrity= + crossorigin, self-host, or pin. See the Security-Misconfiguration explainer.`, reporter: "Passive: SRI Missing", request: request });
}

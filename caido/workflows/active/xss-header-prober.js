/**
 * ============================================================================
 *  ACTIVE WORKFLOW — XSS Variant: Header-Based Reflection
 * ============================================================================
 *  WHAT IT DOES
 *    Some apps reflect request headers into the page (User-Agent, Referer,
 *    X-Forwarded-For, X-Forwarded-Host). This injects a canary with XSS
 *    metacharacters into those headers and checks for un-encoded reflection —
 *    a vector scanners that only fuzz params will miss.
 *
 *  HOW TO RUN  (ACTIVE — right-click a request)
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) { sdk.console.log("no request"); return; }
  const rid = Math.random().toString(36).slice(2, 8);
  const payload = `hx${rid}"><svg onload=alert(${rid})>`;
  const headers = ["User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host", "True-Client-IP", "X-Original-URL"];
  const bodyStr = (b) => { try { if (b && b.toText) return b.toText(); if (b && b.toRaw) return sdk.asString(b.toRaw()); return b ? sdk.asString(b) : ""; } catch (e) { return ""; } };
  let hit = false;
  for (const h of headers) {
    const spec = request.toSpec();
    try { spec.setHeader(h, payload); } catch (e) { continue; }
    let res; try { res = await sdk.requests.send(spec); } catch (e) { continue; }
    const body = bodyStr(res.response.getBody());
    if (body && body.indexOf(payload) !== -1) {
      hit = true;
      sdk.console.log(`[XSS/header] header "${h}" reflected un-encoded`);
      await sdk.findings.create({ title: `XSS via request header "${h}"`, description: `The "${h}" request header is reflected un-encoded into ${request.getPath()} (${request.getHost()}):\n  ${payload}\nConfirm execution in a browser (some headers you can set via the app, others need a proxy). Fix: encode reflected header values + CSP.`, reporter: "Active: XSS Header Prober", request: res.request });
    }
  }
  if (!hit) sdk.console.log("Header XSS: no header reflected un-encoded.");
}

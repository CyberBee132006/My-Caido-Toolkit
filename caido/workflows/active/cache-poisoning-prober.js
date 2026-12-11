/**
 * ============================================================================
 *  ACTIVE WORKFLOW — Web Cache Poisoning Prober
 * ============================================================================
 *  WHAT IT DOES
 *    Sends unkeyed headers (X-Forwarded-Host, X-Forwarded-Scheme,
 *    X-Forwarded-For, X-Host) carrying a canary host and checks whether the
 *    canary is reflected into the response body/headers (links, redirects). If a
 *    cache stores that response, every later visitor gets the poisoned value.
 *
 *  HOW TO RUN  (ACTIVE — right-click a cacheable request, e.g. a page/asset)
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) { sdk.console.log("no request"); return; }
  const rid = Math.random().toString(36).slice(2, 8);
  const canary = `evil-${rid}.example.com`;
  const bodyStr = (b) => { try { if (b && b.toText) return b.toText(); if (b && b.toRaw) return sdk.asString(b.toRaw()); return b ? sdk.asString(b) : ""; } catch (e) { return ""; } };
  const headers = ["X-Forwarded-Host", "X-Forwarded-Scheme", "X-Forwarded-For", "X-Host", "X-Forwarded-Server", "X-Original-Host"];
  let hit = false;
  for (const h of headers) {
    const spec = request.toSpec();
    try { spec.setHeader(h, canary); } catch (e) { continue; }
    let res; try { res = await sdk.requests.send(spec); } catch (e) { continue; }
    const body = bodyStr(res.response.getBody());
    let inHdr = false;
    try { const rh = res.response.getHeaders() || {}; for (const k in rh) if ((rh[k] || []).join(",").indexOf(canary) !== -1) inHdr = true; } catch (e) {}
    if ((body && body.indexOf(canary) !== -1) || inHdr) {
      hit = true;
      // Note cache hints if present.
      let cacheHint = "";
      try { const rh = res.response.getHeaders() || {}; for (const k in rh) if (/^(x-cache|age|cf-cache-status)$/i.test(k)) cacheHint += ` ${k}:${(rh[k]||[]).join(",")}`; } catch (e) {}
      sdk.console.log(`[Cache] "${h}" reflected canary${cacheHint ? " ("+cacheHint.trim()+")" : ""}`);
      await sdk.findings.create({ title: `Web cache poisoning candidate — "${h}"`, description: `The unkeyed header "${h}" is reflected into the response for ${request.getPath()} (${request.getHost()}) as "${canary}"${cacheHint ? " ; cache headers:" + cacheHint : ""}. If this response is cached, the poisoned host/link is served to other users (redirect hijack, XSS, link rewrite). Confirm it is cacheable and the cache key excludes this header. Fix: include the header in the cache key or stop trusting it. See the cache-poisoning explainer.`, reporter: "Active: Cache Poisoning", request: res.request });
      break;
    }
  }
  if (!hit) sdk.console.log("Cache poisoning: no unkeyed header reflected.");
}

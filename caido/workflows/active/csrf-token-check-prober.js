/**
 * ============================================================================
 *  ACTIVE WORKFLOW — CSRF Protection Check
 * ============================================================================
 *  WHAT IT DOES
 *    For a state-changing request, re-sends it three ways and reports if the
 *    action still succeeds without proper anti-CSRF protection:
 *      (1) token/CSRF header removed,
 *      (2) token value corrupted,
 *      (3) a cross-site-style request (no custom header, Origin changed).
 *    Also flags SameSite reliance. Covers AppSecExplained CSRF + OWASP CSRF
 *    Prevention.
 *
 *  HOW TO RUN  (ACTIVE — right-click a POST/PUT/DELETE that changes state)
 *  ⚠ It REPLAYS a state-changing action. Use on a test account / authorised app.
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) { sdk.console.log("no request"); return; }
  const method = request.getMethod();
  if (["GET", "HEAD", "OPTIONS"].includes(method)) { sdk.console.log("CSRF: GET/HEAD — pick a state-changing request (POST/PUT/DELETE)."); return; }
  const bodyStr = (b) => { try { if (b && b.toText) return b.toText(); if (b && b.toRaw) return sdk.asString(b.toRaw()); return b ? sdk.asString(b) : ""; } catch (e) { return ""; } };
  const headerVal = (o, n) => { const h = (o.getHeaders && o.getHeaders()) || {}; const l = n.toLowerCase(); for (const k in h) if (k.toLowerCase() === l) return (h[k] || []).join(", "); return ""; };

  // baseline (legit request)
  let base; try { base = await sdk.requests.send(request.toSpec()); } catch (e) { sdk.console.log("CSRF: baseline failed"); return; }
  const baseCode = base.response.getCode();
  const baseLen = bodyStr(base.response.getBody()).length;
  const okLike = (res) => { const c = res.response.getCode(); const l = bodyStr(res.response.getBody()).length; return c === baseCode && c < 400 && Math.abs(l - baseLen) < Math.max(60, baseLen * 0.25); };

  const body = bodyStr(request.getBody && request.getBody());
  const tokenNames = ["csrf", "xsrf", "_token", "authenticity_token", "__requestverificationtoken", "csrfmiddlewaretoken", "anti-forgery"];
  const results = [];

  // (1) strip CSRF header(s)
  (function () {
    const spec = request.toSpec();
    let stripped = false;
    try { const h = request.getHeaders() || {}; for (const k in h) if (/csrf|xsrf|x-requested-with/i.test(k)) { try { spec.removeHeader(k); stripped = true; } catch (e) {} } } catch (e) {}
    if (stripped) results.push(["removed CSRF/XHR header", spec]);
  })();
  // (2) corrupt a token in the body
  if (body) {
    let newBody = body;
    for (const t of tokenNames) { const re = new RegExp("(" + t + "[^=&]*=)[^&]*", "i"); if (re.test(newBody)) newBody = newBody.replace(re, "$1INVALID" + Math.random().toString(36).slice(2, 6)); }
    if (newBody !== body) { const spec = request.toSpec(); try { spec.setBody(newBody); results.push(["corrupted body token", spec]); } catch (e) {} }
  }
  // (3) cross-site simulation: foreign Origin + drop XHR header
  (function () {
    const spec = request.toSpec();
    try { spec.setHeader("Origin", "https://evil-csrf.example.com"); } catch (e) {}
    try { const h = request.getHeaders() || {}; for (const k in h) if (/x-requested-with/i.test(k)) { try { spec.removeHeader(k); } catch (e) {} } } catch (e) {}
    results.push(["foreign Origin, no XHR header", spec]);
  })();

  if (!results.length) { sdk.console.log("CSRF: no token/header found to tamper — check how state-change is authorized."); }
  let weak = [];
  for (const [label, spec] of results) {
    let res; try { res = await sdk.requests.send(spec); } catch (e) { continue; }
    if (okLike(res)) { weak.push(label); sdk.console.log(`[CSRF] still succeeded with: ${label}`); }
  }
  if (weak.length) {
    await sdk.findings.create({ title: `Weak/absent CSRF protection (${weak.length})`, description: `${method} ${request.getPath()} (${request.getHost()}) still succeeded after: ${weak.join("; ")}. The action is likely forgeable cross-site. Confirm with a real cross-origin PoC. Fix: per-request synchronizer token validated server-side, SameSite=Lax/Strict cookies, and check Origin. See the CSRF explainer.`, reporter: "Active: CSRF Check", request: request });
  } else {
    sdk.console.log("CSRF: tampered variants were rejected (protection appears present).");
  }
}

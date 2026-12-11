/**
 * ============================================================================
 *  ACTIVE WORKFLOW — Rate-Limit / Brute-Force Guard Prober
 * ============================================================================
 *  WHAT IT DOES
 *    Fires a short burst of identical requests and reports whether the server
 *    ever responds 429 / Retry-After / a lockout. No throttling on a login,
 *    OTP, password-reset or coupon endpoint = brute-force / credential-stuffing
 *    risk.
 *
 *  HOW TO RUN  (ACTIVE — right-click a sensitive endpoint, e.g. /login)
 *  ⚠ Sends ~15 requests. Authorised targets only; do not hammer production.
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) { sdk.console.log("no request"); return; }
  const N = 15;
  let throttled = false, firstThrottleAt = -1;
  const codes = {};
  for (let i = 0; i < N; i++) {
    let res; try { res = await sdk.requests.send(request.toSpec()); } catch (e) { continue; }
    const code = res.response.getCode();
    codes[code] = (codes[code] || 0) + 1;
    let retryAfter = false;
    try { const h = res.response.getHeaders() || {}; for (const k in h) if (k.toLowerCase() === "retry-after") retryAfter = true; } catch (e) {}
    if (code === 429 || retryAfter) { throttled = true; if (firstThrottleAt === -1) firstThrottleAt = i + 1; break; }
  }
  const summary = Object.entries(codes).map(([c, n]) => `${c}×${n}`).join(", ");
  if (throttled) { sdk.console.log(`Rate limit: throttled after ${firstThrottleAt} requests (${summary}).`); return; }
  sdk.console.log(`[RateLimit] no throttling across ${N} requests (${summary})`);
  await sdk.findings.create({ title: "No rate limiting detected", description: `${request.getMethod()} ${request.getPath()} (${request.getHost()}) answered ${N} rapid identical requests with no 429 / Retry-After / lockout (${summary}). If this is a login, OTP, password-reset, coupon or messaging endpoint, it is open to brute force, credential stuffing, OTP bombing and abuse. Fix: per-account + per-IP rate limiting, lockouts, CAPTCHA on sensitive flows. See the auth-failures checklist.`, reporter: "Active: Rate-Limit Prober", request: request });
}

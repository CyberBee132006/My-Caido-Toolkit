/**
 * ============================================================================
 *  ACTIVE WORKFLOW — Session Token Analysis
 * ============================================================================
 *  WHAT IT DOES
 *    Requests the endpoint several times and collects the session cookies the
 *    server sets. It flags: tokens that look low-entropy / sequential /
 *    predictable, decodable tokens (base64 JSON, hex) that may expose data, and
 *    the SAME token re-issued (no rotation). Covers OWASP Session Management.
 *
 *  HOW TO RUN  (ACTIVE — right-click a login or session-issuing request)
 *  Note: true session fixation needs a login flow — see the Session explainer.
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) { sdk.console.log("no request"); return; }
  const getSetCookies = (res) => { const out = []; try { const h = res.response.getHeaders() || {}; for (const k in h) if (k.toLowerCase() === "set-cookie") (h[k] || []).forEach((v) => out.push(v)); } catch (e) {} return out; };
  const sidNames = /(sess|sid|session|auth|token|jwt|phpsessid|jsessionid|asp\.net_sessionid|connect\.sid)/i;
  const samples = [];
  for (let i = 0; i < 5; i++) { let res; try { res = await sdk.requests.send(request.toSpec()); } catch (e) { continue; } getSetCookies(res).forEach((c) => { const nv = c.split(";")[0]; const eq = nv.indexOf("="); const n = nv.slice(0, eq), v = nv.slice(eq + 1); if (sidNames.test(n) && v.length >= 6) samples.push({ n: n.trim(), v }); }); }
  if (!samples.length) { sdk.console.log("Session: no session-like Set-Cookie issued by this request."); return; }
  const issues = [];
  const vals = samples.map((s) => s.v);
  const name = samples[0].n;
  // entropy / length
  const minLen = Math.min(...vals.map((v) => v.length));
  if (minLen < 16) issues.push(`token is short (${minLen} chars) — may be brute-forceable.`);
  // charset entropy
  const uniq = new Set(vals.join("").split("")).size;
  if (uniq <= 16) issues.push(`low character variety (${uniq} distinct) — looks hex/low-entropy.`);
  // sequential/numeric
  if (vals.every((v) => /^\d+$/.test(v))) issues.push("purely numeric token — likely sequential/predictable.");
  // decodable
  const first = vals[0];
  try { const dec = typeof atob === "function" ? atob(first.replace(/-/g, "+").replace(/_/g, "/")) : ""; if (dec && (dec.indexOf("{") !== -1 || /user|id|role|email/i.test(dec))) issues.push("token base64-decodes to readable data (may leak/alter identity)."); } catch (e) {}
  // rotation
  if (new Set(vals).size === 1 && vals.length > 1) issues.push("same token returned every time (no rotation on issue).");
  if (!issues.length) { sdk.console.log(`Session: "${name}" looks reasonable across ${vals.length} samples.`); return; }
  sdk.console.log(`[Session] "${name}" issues: ${issues.join(" ")}`);
  await sdk.findings.create({ title: `Weak session token — "${name}"`, description: `The session cookie "${name}" issued by ${request.getPath()} (${request.getHost()}) shows:\n - ${issues.join("\n - ")}\n\nTest predictability, fixation (does it rotate after login?), and whether decoded contents can be tampered. Fix: 128+ bits CSPRNG opaque tokens, rotate on auth, HttpOnly+Secure+SameSite. See the Session-Management explainer.`, reporter: "Active: Session Token Analysis", request: request });
}

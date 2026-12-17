/**
 * ============================================================================
 *  PASSIVE WORKFLOW — JSONP / Reflected Callback Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Detects JSONP endpoints: a request carrying a callback-style parameter
 *    (callback, cb, jsonp, json_callback, ...) whose VALUE is reflected back at
 *    the start of the response as a JavaScript function-call wrapper, e.g.
 *        myCallback({"user":"admin", ...})
 *    served with a JS content-type. JSONP is a double bug magnet:
 *      1. CROSS-SITE DATA THEFT — any site can <script src=...> the endpoint and
 *         read the (often authenticated) JSON if there is no origin check.
 *      2. REFLECTED XSS — if the callback name is not validated, an attacker
 *         controls raw JavaScript before the parens: callback=alert(1)//
 *
 *    PASSIVE: observes only. Prove the XSS variant by changing the callback
 *    name to a payload in Replay; prove the data-theft variant by requesting it
 *    from an unrelated origin without the session cookie.
 *
 *  WHY REGEX
 *    A single anchored regex models the JSONP response shape — optional
 *    leading junk, then identifier(  — and we confirm the identifier equals the
 *    reflected parameter value, which is what distinguishes JSONP from an
 *    ordinary JS file that merely starts with a function call.
 *
 *  WIRING
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 *
 *  @param {HttpInput} input   - { request, response }
 *  @param {SDK} sdk
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;

  const headerVal = (obj, name) => {
    const headers = (obj.getHeaders && obj.getHeaders()) || {};
    const lower = name.toLowerCase();
    for (const k in headers) if (k.toLowerCase() === lower) return (headers[k] || []).join(", ");
    return undefined;
  };
  const bodyToString = (body) => {
    if (!body) return "";
    try { if (typeof body.toText === "function") return body.toText(); } catch (e) {}
    try { if (typeof body.toRaw === "function") return sdk.asString(body.toRaw()); } catch (e) {}
    try { return sdk.asString(body); } catch (e) {}
    return String(body);
  };

  // Candidate callback parameter names (case-insensitive).
  const CB_NAMES = /^(callback|cb|jsonp|jsonpcallback|json_callback|jsoncallback|jcb|cbfunc|func|method|onload)$/i;

  const query = request.getQuery() || "";
  const pairs = query.split("&").filter(Boolean);
  let cbName = null, cbVal = null;
  for (const pair of pairs) {
    const eq = pair.indexOf("=");
    if (eq === -1) continue;
    const name = pair.slice(0, eq);
    if (!CB_NAMES.test(name)) continue;
    let value = pair.slice(eq + 1);
    try { value = decodeURIComponent(value.replace(/\+/g, " ")); } catch (e) {}
    if (value && value.length >= 2 && value.length < 120) { cbName = name; cbVal = value; break; }
  }
  if (!cbVal) return;

  // Response must look like executable JS (that is how a JSONP reply is served).
  const ctype = (headerVal(response, "content-type") || "").toLowerCase();
  const jsType = ctype.includes("javascript") || ctype.includes("ecmascript") ||
                 ctype.includes("application/json-p") || ctype === "";

  const body = bodyToString(response.getBody());
  if (!body) return;

  // Is the reflected callback value used as the wrapping function name?
  // Escape regex metachars in the (attacker-influenced) value before building a RegExp.
  const safe = cbVal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const wrap = new RegExp("(^|[^\\w$.])" + safe + "\\s*\\(");
  const reflectedAsCall = wrap.test(body.slice(0, 600));
  if (!reflectedAsCall) return;

  // Classify the callback name: validated identifier vs attacker-controllable JS.
  const strictIdent = /^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*$/.test(cbVal);
  const hasJsMeta   = /[()<>'"`;=\/]/.test(cbVal);

  // Cross-origin exposure: no ACAO restriction + no cookie-independent check is
  // the dangerous case; we at least record whether CORS is wide open too.
  const acao = (headerVal(response, "access-control-allow-origin") || "").trim();

  sdk.console.log(`[JSONP] ${request.getPath()} wraps response in ${cbName}=${cbVal}(...)`);

  await sdk.findings.create({
    title: hasJsMeta
      ? "JSONP callback not validated — reflected XSS via callback name"
      : "JSONP endpoint (cross-site data theft risk)",
    description:
      `${request.getMethod()} ${request.getPath()} (${request.getHost()}) is JSONP: the "${cbName}" ` +
      `parameter value is reflected as the wrapping function — ${cbVal}(...).\n\n` +
      (hasJsMeta
        ? `The callback name contains JS metacharacters and was reflected un-sanitised, so an ` +
          `attacker controls raw JavaScript (e.g. ${cbName}=alert(document.domain)//). That is ` +
          `reflected XSS.\n\n`
        : `The callback name currently looks like a plain identifier${strictIdent ? "" : ""}, but ` +
          `test it with metacharacters in Replay to confirm it is validated.\n\n`) +
      `Separately, any site can <script src> this endpoint and read the JSON cross-origin ` +
      `(ACAO: ${acao || "not set"}). If the data is authenticated/sensitive, that is a ` +
      `leak.\n\nFix: prefer CORS+JSON over JSONP; if JSONP is required, allow-list the callback ` +
      `name to [A-Za-z0-9_$.]+ and never return sensitive data. (CWE-79 / CWE-345)`,
    reporter: "Passive: JSONP Callback Detector",
    request: request,
  });
}

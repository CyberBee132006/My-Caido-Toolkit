/**
 * ============================================================================
 *  PASSIVE WORKFLOW — CSS Injection / Style-Context Reflection Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Flags when a user-controlled parameter value is reflected INTO a CSS
 *    context in the response — inside a <style>...</style> block, inside a
 *    style="..." attribute, or inside a url(...) / @import built from input.
 *    Reflection into CSS is the root of CSS injection: data exfiltration via
 *    attribute selectors + url() (stealing CSRF tokens / input values), UI
 *    redress, and in older/relaxed parsers a pivot to script execution
 *    (expression(), -moz-binding, </style> break-out to HTML).
 *
 *    This is PASSIVE: it only observes natural traffic you generate while
 *    browsing — it injects nothing. Confirm/escalate with the active
 *    "CSS Injection Prober" and payloads in payloads/xss/.
 *
 *  WHY REGEX
 *    We locate the reflected value, then test the ~120 chars BEFORE it against
 *    regexes that recognise "are we currently inside CSS?" — an open <style>
 *    with no closing tag yet, an unclosed style= attribute, or a url(/@import
 *    token. That context test is what separates a real CSS-injection lead from
 *    a harmless reflection elsewhere on the page.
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

  // --- tiny helpers (same shape the other passive workflows use) ------------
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

  // Only HTML/CSS responses can carry a CSS context.
  const ctype = (headerVal(response, "content-type") || "").toLowerCase();
  if (!(ctype.includes("html") || ctype.includes("css") || ctype === "")) return;

  const body = bodyToString(response.getBody());
  if (!body) return;

  // --- candidate values: query params ---------------------------------------
  const query = request.getQuery() || "";
  const pairs = query.split("&").filter(Boolean);

  // Regexes that answer: "is index i inside a CSS context?"
  const inStyleBlock = (before) => {
    const lastOpen  = before.toLowerCase().lastIndexOf("<style");
    const lastClose = before.toLowerCase().lastIndexOf("</style");
    return lastOpen !== -1 && lastOpen > lastClose;
  };
  const inStyleAttr = (before) => /style\s*=\s*(["'])[^"']*$/i.test(before);
  const inCssUrl    = (before) => /(url\s*\(|@import)[^;{}]*$/i.test(before);

  const CSS_META = /[{}();:<>\\"']/; // chars that let you break out of / abuse CSS

  const hits = [];
  for (const pair of pairs) {
    const eq = pair.indexOf("=");
    if (eq === -1) continue;
    const name = pair.slice(0, eq);
    let value = pair.slice(eq + 1);
    try { value = decodeURIComponent(value.replace(/\+/g, " ")); } catch (e) {}
    if (!value || value.length < 4) continue;   // skip noise
    if (/^[0-9]+$/.test(value)) continue;        // skip pure-numeric ids

    // Find every reflection of the value and test the preceding context.
    let from = 0, idx;
    while ((idx = body.indexOf(value, from)) !== -1) {
      const before = body.slice(Math.max(0, idx - 120), idx);
      let where = null;
      if (inStyleBlock(before)) where = "<style> block";
      else if (inStyleAttr(before)) where = "style= attribute";
      else if (inCssUrl(before)) where = "url()/@import";
      if (where) {
        hits.push({ name, value, where, meta: CSS_META.test(value) });
        break; // one hit per param is enough to report
      }
      from = idx + value.length;
    }
  }

  if (!hits.length) return;

  const anyMeta = hits.some((h) => h.meta);
  const lines = hits
    .map((h) => `  - param "${h.name}" reflected inside ${h.where}` +
                (h.meta ? " (value already contains CSS metacharacters { } ; : ( ) )" : ""))
    .join("\n");

  sdk.console.log(`[CSS-Injection] ${request.getPath()} reflects ${hits.length} param(s) into a CSS context`);

  await sdk.findings.create({
    title: anyMeta
      ? "CSS injection likely — input reflected into CSS with metacharacters"
      : "Input reflected into a CSS context (possible CSS injection)",
    description:
      `${request.getMethod()} ${request.getPath()} (${request.getHost()}) reflects user input into CSS:\n` +
      `${lines}\n\n` +
      `Impact: attribute-selector + url() exfiltration of secrets rendered on the page ` +
      `(CSRF tokens, partial passwords), UI redressing, and </style> break-out to HTML/JS ` +
      `when the value is not encoded. Prove it with the active "CSS Injection Prober" and ` +
      `payloads/xss/.\n\nFix: CSS-context output encoding; never build <style>, style= or ` +
      `url() from untrusted input; strict CSP (style-src). (CWE-79 / CWE-116)`,
    reporter: "Passive: CSS Injection Detector",
    request: request,
  });
}

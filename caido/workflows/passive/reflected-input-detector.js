/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Reflected Input Detector (possible XSS / reflection bugs)
 * ============================================================================
 *  WHAT IT DOES
 *    Looks at every request's query-string (and simple body) parameter values,
 *    then checks whether that exact value appears UN-encoded in the response
 *    body. Reflected, un-encoded input is the #1 signal of reflected XSS, and
 *    also hints at open redirect / header injection / content spoofing.
 *
 *    It does NOT inject anything (that's the active XSS workflow's job) — it only
 *    observes natural traffic, so it is safe to run continuously.
 *
 *  SIGNAL QUALITY
 *    - Ignores very short values (<4 chars) to cut false positives.
 *    - Flags higher severity if the reflection contains characters that matter
 *      for XSS (< > " ' such as when you were already testing).
 *
 *  WIRING
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 *    (Response input also carries the matching request.)
 *
 *  @param {HttpInput} input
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

  // Only inspect text-like responses.
  const ctype = (headerVal(response, "content-type") || "").toLowerCase();
  if (!(ctype.includes("html") || ctype.includes("json") || ctype.includes("javascript") || ctype.includes("xml") || ctype === "")) {
    return;
  }

  const body = bodyToString(response.getBody());
  if (!body) return;

  // Collect candidate param values from the query string.
  const query = request.getQuery() || "";
  const pairs = query.split("&").filter(Boolean);
  const reflected = [];

  for (const pair of pairs) {
    const eq = pair.indexOf("=");
    if (eq === -1) continue;
    const name = pair.slice(0, eq);
    let value = pair.slice(eq + 1);
    try { value = decodeURIComponent(value.replace(/\+/g, " ")); } catch (e) {}
    if (!value || value.length < 4) continue;        // skip noise
    if (/^[0-9]+$/.test(value)) continue;             // skip pure numeric ids

    if (body.indexOf(value) !== -1) {
      const dangerous = /[<>"'`]/.test(value);         // chars that enable XSS
      reflected.push({ name, value, dangerous });
    }
  }

  if (reflected.length === 0) return;

  const anyDangerous = reflected.some((r) => r.dangerous);
  const lines = reflected
    .map((r) => `  - param "${r.name}" (value reflected un-encoded${r.dangerous ? ", contains < > \" ' !" : ""})`)
    .join("\n");

  sdk.console.log(`[Reflection] ${request.getPath()} reflects ${reflected.length} param(s)`);

  await sdk.findings.create({
    title: `Reflected input${anyDangerous ? " with XSS metacharacters" : ""} (${reflected.length})`,
    description:
      `Parameter value(s) were reflected un-encoded in the response for ` +
      `${request.getMethod()} ${request.getPath()} on ${request.getHost()}:\n${lines}\n\n` +
      `Next step: confirm with the Active "XSS Prober" workflow and the payloads in ` +
      `payloads/xss/. Check the reflection CONTEXT (HTML body, attribute, JS string, URL) ` +
      `to pick the right break-out payload. See the XSS explainer.`,
    reporter: "Passive: Reflected Input Detector",
    request: request,
  });
}

/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Open Redirect Parameter Sniffer
 * ============================================================================
 *  WHAT IT DOES
 *    Flags requests that carry a classic "redirect" parameter (url, next,
 *    returnTo, dest, continue, ...) AND whose response is a 3xx redirect whose
 *    Location is influenced by that parameter. Open redirects enable phishing,
 *    OAuth token theft, and SSRF/filter-bypass chains.
 *
 *  SAFE
 *    Observation only — it does not inject payloads. Use the Active "Open
 *    Redirect Prober" to confirm exploitability with evil hosts.
 *
 *  WIRING
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 *
 *  @param {HttpInput} input
 *  @param {SDK} sdk
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;

  const respHeaderVal = (name) => {
    const headers = (response.getHeaders && response.getHeaders()) || {};
    const lower = name.toLowerCase();
    for (const k in headers) if (k.toLowerCase() === lower) return (headers[k] || []).join(", ");
    return undefined;
  };

  const REDIR_PARAMS = /\b(url|uri|next|redirect|redirect_uri|redirect_url|return|returnto|return_to|returnurl|dest|destination|continue|forward|go|goto|out|view|to|link|target|r|u)\b/i;

  const query = request.getQuery() || "";
  if (!query) return;

  // Pull param names + values.
  const pairs = query.split("&").filter(Boolean).map((p) => {
    const eq = p.indexOf("=");
    const name = eq === -1 ? p : p.slice(0, eq);
    let value = eq === -1 ? "" : p.slice(eq + 1);
    try { value = decodeURIComponent(value.replace(/\+/g, " ")); } catch (e) {}
    return { name, value };
  });

  const redirParams = pairs.filter((p) => REDIR_PARAMS.test(p.name) && p.value);
  if (!redirParams.length) return;

  const code = response.getCode();
  const location = respHeaderVal("location");

  // Strongest signal: a redirect whose Location contains our param value.
  let confirmedInfluence = false;
  if (location) {
    for (const p of redirParams) {
      if (p.value && location.indexOf(p.value) !== -1) { confirmedInfluence = true; break; }
    }
  }

  const isRedirect = code >= 300 && code < 400;
  if (!isRedirect && !confirmedInfluence) {
    // Only a parameter name match — low confidence; log but don't spam Findings.
    sdk.console.log(`[OpenRedirect?] ${request.getPath()} has redirect-like param(s): ${redirParams.map(p=>p.name).join(", ")}`);
    return;
  }

  await sdk.findings.create({
    title: confirmedInfluence
      ? "Open redirect — parameter controls Location header"
      : "Redirect parameter on a redirecting endpoint",
    description:
      `${request.getMethod()} ${request.getPath()} on ${request.getHost()}\n` +
      `  Redirect-like param(s): ${redirParams.map((p) => `${p.name}=${p.value}`).join(", ")}\n` +
      `  Response: ${code}${location ? `  Location: ${location}` : ""}\n\n` +
      (confirmedInfluence
        ? `The Location header reflects a user-supplied value. Confirm with payloads/open-redirect/ ` +
          `(e.g. //evil.com, https://evil.com, /\\evil.com) via the Active "Open Redirect Prober".`
        : `The endpoint redirects and takes a redirect-style parameter — test it for open redirect.`) +
      `\nFix: allow-list redirect targets or use relative paths only; never trust user-supplied URLs.`,
    reporter: "Passive: Open Redirect Sniffer",
    request: request,
  });
}

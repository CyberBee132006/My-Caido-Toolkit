/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Source Map Exposure Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Flags JavaScript/CSS responses that advertise a source map — the
 *    "//# sourceMappingURL=app.min.js.map" footer (or a SourceMap: response
 *    header). Published .map files de-minify the bundle back into original,
 *    commented source: internal paths, developer comments, unused/admin API
 *    routes, feature flags and sometimes hard-coded secrets. It is one of the
 *    highest-ROI recon findings and a staple of real bug-bounty reports.
 *
 *    PASSIVE: it only reads what your browser already downloaded. It does NOT
 *    fetch the .map itself — it reports the disclosure so you can pull the map
 *    manually (then review it with the "secrets in response" workflow).
 *
 *  WHY REGEX
 *    Minifiers emit the pointer in a fixed shape, so a couple of anchored
 *    regexes catch it cleanly across webpack/rollup/esbuild/terser output:
 *      //# sourceMappingURL=...   //@ sourceMappingURL=...   /*# ... *\/
 *    plus the SourceMap / X-SourceMap response headers.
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

  const path  = (request.getPath() || "").toLowerCase();
  const ctype = (headerVal(response, "content-type") || "").toLowerCase();

  // Scope to script/style-ish responses to keep this quiet and accurate.
  const looksScript = ctype.includes("javascript") || ctype.includes("css") ||
                      /\.(js|mjs|css)(\?|$)/.test(path);

  // 1) Response header advertising the map (either spelling).
  const hdrMap = headerVal(response, "sourcemap") || headerVal(response, "x-sourcemap");

  // 2) Direct hit: the request IS a .map file served with 200.
  const isMapFile = /\.map(\?|$)/.test(path) && response.getCode &&
                    response.getCode() >= 200 && response.getCode() < 300;

  let inlineMatch = null;
  if (!hdrMap && !isMapFile && looksScript) {
    const body = bodyToString(response.getBody());
    if (body) {
      // Only scan the tail — the pointer is always near the end of the bundle.
      const tail = body.length > 4000 ? body.slice(-4000) : body;
      const m = tail.match(/[\/*][*@#]\s*sourceMappingURL\s*=\s*([^\s"'*]+)/i);
      if (m) inlineMatch = m[1];
    }
  }

  if (!hdrMap && !isMapFile && !inlineMatch) return;

  const detail = isMapFile
    ? "the .map file itself is served (200) and publicly readable"
    : hdrMap
      ? `advertised via response header: SourceMap: ${hdrMap}`
      : `advertised inline: sourceMappingURL=${inlineMatch}`;

  sdk.console.log(`[SourceMap] ${request.getPath()} — ${detail}`);

  await sdk.findings.create({
    title: isMapFile ? "Source map file is publicly accessible"
                     : "Source map exposed (original source recoverable)",
    description:
      `${request.getPath()} (${request.getHost()}) ${detail}.\n\n` +
      `A reachable .map reconstructs the original, un-minified source — internal ` +
      `paths, comments, hidden/admin routes, feature flags and occasionally secrets. ` +
      `Pull the map (open sources in devtools, or fetch the URL) and review it; ` +
      `grep it with the "Secrets in response" workflow.\n\n` +
      `Fix: do not deploy .map files to production (or restrict them to internal IPs / ` +
      `auth), and strip the sourceMappingURL footer from prod bundles. (CWE-540 / CWE-200)`,
    reporter: "Passive: Source Map Exposure Detector",
    request: request,
  });
}

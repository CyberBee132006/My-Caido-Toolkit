/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Directory Listing Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Flags auto-generated directory index pages ("Index of /", Apache/nginx
 *    listing markup) that expose files not meant to be browsable.
 *
 *  HOW TO RUN  (PASSIVE)
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;
  if (response.getCode() !== 200) return;
  const bodyStr = (o) => { try { const b = o.getBody && o.getBody(); if (!b) return ""; if (b.toText) return b.toText(); if (b.toRaw) return sdk.asString(b.toRaw()); return sdk.asString(b); } catch (e) { return ""; } };
  const body = bodyStr(response);
  if (!(/<title>\s*Index of \//i.test(body) || /<h1>\s*Index of \//i.test(body) || (/Directory listing for /i.test(body) && /<ul>/i.test(body)))) return;
  sdk.console.log(`[Dir Listing] ${request.getPath()}`);
  await sdk.findings.create({
    title: "Directory listing enabled",
    description: `${request.getPath()} (${request.getHost()}) returns an auto-generated directory index, exposing files that may not be meant for browsing (backups, configs, source).\n\nFix: disable autoindex (Apache Options -Indexes / nginx autoindex off). Then review what was exposed. (CWE-548)`,
    reporter: "Passive: Directory Listing Detector",
    request: request,
  });
}

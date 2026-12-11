/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Secrets in Request URL Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Flags sensitive values carried in the query string (api_key, token,
 *    password, session, secret, access_token...). URLs end up in server logs,
 *    browser history, proxies and the Referer header — secrets must not live
 *    there.
 *
 *  HOW TO RUN  (PASSIVE)
 *    On Intercept Request -> (In Scope) -> Javascript(this) -> Passive End
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) return;
  const query = (request.getQuery() || "");
  if (!query) return;
  const names = query.split("&").map((p) => (p.split("=")[0] || "").toLowerCase());
  const risky = ["password", "passwd", "pwd", "token", "access_token", "id_token", "refresh_token", "api_key", "apikey", "secret", "client_secret", "session", "sessionid", "sid", "auth", "key", "signature"];
  const hits = names.filter((n) => risky.some((r) => n === r || n.includes(r)));
  if (!hits.length) return;
  sdk.console.log(`[URL Secret] ${request.getPath()} carries: ${hits.join(", ")}`);
  await sdk.findings.create({
    title: `Sensitive data in URL query (${hits.join(", ")})`,
    description: `${request.getMethod()} ${request.getPath()} (${request.getHost()}) puts sensitive parameter(s) in the URL: ${hits.join(", ")}.\n\nURLs leak via access logs, browser history, proxy caches and the Referer header to third parties. Fix: move secrets to POST body or headers; rotate anything exposed. (CWE-598)`,
    reporter: "Passive: Secrets-in-URL Detector",
    request: request,
  });
}

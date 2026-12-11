/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Automatic 401/403 Bypass Prober
 * ============================================================================
 *  WHAT IT DOES
 *    When a response comes back 401 (Unauthorized) or 403 (Forbidden), this
 *    automatically re-issues the request with a series of well-known access-
 *    control bypass tricks (spoofed client-IP headers). If any variant returns
 *    200, it raises a Finding — you may have found broken access control.
 *
 *    Adapted and extended from Caido's official X-Forwarded-For example.
 *
 *  ⚠ ACTIVE SIDE-EFFECT
 *    Although wired as a *passive* workflow, this SENDS extra requests. Only
 *    enable it against targets you are authorised to test. Each original 401/403
 *    triggers up to a handful of extra requests.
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

  const code = response.getCode();
  if (code !== 401 && code !== 403) return;

  // Bypass techniques: header name -> value. Many apps trust these from a proxy.
  const headerTricks = [
    ["X-Forwarded-For", "127.0.0.1"],
    ["X-Forwarded-For", "localhost"],
    ["X-Real-IP", "127.0.0.1"],
    ["X-Originating-IP", "127.0.0.1"],
    ["X-Remote-IP", "127.0.0.1"],
    ["X-Remote-Addr", "127.0.0.1"],
    ["X-Client-IP", "127.0.0.1"],
    ["X-Host", "localhost"],
    ["X-Forwarded-Host", "localhost"],
    ["X-Custom-IP-Authorization", "127.0.0.1"],
  ];

  const reqId = request.getId();
  sdk.console.log(`[403 Bypass] ${code} on ${request.getMethod()} ${request.getPath()} (req ${reqId}) — probing...`);

  for (const [name, value] of headerTricks) {
    try {
      const spec = request.toSpec();
      spec.setHeader(name, value);
      const res = await sdk.requests.send(spec);
      const newCode = res.response.getCode();
      if (newCode >= 200 && newCode < 300) {
        await sdk.findings.create({
          title: `Possible ${code} bypass via ${name}`,
          description:
            `Original: ${request.getMethod()} ${request.getPath()} on ${request.getHost()} -> ${code}.\n` +
            `With header "${name}: ${value}" the same request returned ${newCode}.\n\n` +
            `This suggests the access control trusts a client-supplied header. Verify the ` +
            `response body actually contains protected content (not just a 200 error page). ` +
            `Also try path tricks (see Active "403 Bypass" workflow): /admin/., /admin%2f, ` +
            `/admin/..;/, case changes, and method changes.\n\n` +
            `Fix: never trust X-Forwarded-* / client IP headers for authorization; enforce ` +
            `access control server-side on the canonical path.`,
          reporter: "Passive: 401/403 Bypass Prober",
          request: res.request,
        });
        return; // one confirmed bypass is enough; stop probing this request
      }
    } catch (e) {
      sdk.console.warn(`[403 Bypass] ${name} attempt failed: ${e}`);
    }
  }
}

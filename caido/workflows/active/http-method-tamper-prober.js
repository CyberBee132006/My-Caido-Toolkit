/**
 * ============================================================================
 *  ACTIVE WORKFLOW — HTTP Method Tamper Prober
 * ============================================================================
 *  WHAT IT DOES
 *    Re-sends the request with alternate methods (OPTIONS, PUT, DELETE, PATCH,
 *    TRACE, and a bogus FOO) and reports which are accepted. Finds dangerous
 *    enabled methods (write via PUT/DELETE, XST via TRACE) and method-based
 *    auth bypass (e.g. GET blocked but HEAD/POST allowed).
 *
 *  HOW TO RUN  (ACTIVE — right-click a request)
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) { sdk.console.log("no request"); return; }
  const orig = request.getMethod();
  const methods = ["OPTIONS", "PUT", "DELETE", "PATCH", "TRACE", "HEAD", "FOOBAR"].filter((x) => x !== orig);
  const interesting = [];
  for (const meth of methods) {
    const spec = request.toSpec();
    try { spec.setMethod(meth); } catch (e) { continue; }
    let res; try { res = await sdk.requests.send(spec); } catch (e) { continue; }
    const code = res.response.getCode();
    // 2xx/3xx to a write/odd method is noteworthy; TRACE 200 = XST.
    if ((code >= 200 && code < 400) || (meth === "TRACE" && code === 200)) interesting.push(`${meth}=${code}`);
  }
  if (!interesting.length) { sdk.console.log("Method tamper: no alternate method accepted."); return; }
  sdk.console.log(`[Method] ${request.getPath()} accepts: ${interesting.join(", ")}`);
  await sdk.findings.create({ title: `Alternate HTTP methods accepted (${interesting.join(", ")})`, description: `${request.getPath()} (${request.getHost()}) accepted non-standard method(s): ${interesting.join(", ")} (original ${orig}).\n - PUT/DELETE/PATCH 2xx -> possible unauthenticated write.\n - TRACE 200 -> Cross-Site Tracing.\n - A method succeeding where ${orig} is blocked -> method-based auth bypass.\nVerify impact. Fix: allow only the methods each route needs. See payloads/auth-bypass/.`, reporter: "Active: HTTP Method Tamper", request: request });
}

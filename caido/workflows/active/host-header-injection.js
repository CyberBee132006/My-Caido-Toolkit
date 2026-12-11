/**
 * ============================================================================
 *  ACTIVE WORKFLOW — Host Header Injection
 * ============================================================================
 *  WHAT IT DOES
 *    Re-sends the request with a poisoned Host (and X-Forwarded-Host) header and
 *    checks whether the attacker host is reflected in the response body or in a
 *    redirect Location. Host-header injection enables password-reset poisoning,
 *    cache poisoning and routing-based SSRF.
 *
 *  HOW TO RUN
 *    Right-click request -> Run workflow -> Host Header Injection.
 *
 *  @param {HttpInput} input
 *  @param {SDK} sdk
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) { sdk.console.log("Host Header: no request."); return; }

  const EVIL = "evil-oob.example";
  const bodyToString = (body) => {
    if (!body) return "";
    try { if (typeof body.toText === "function") return body.toText(); } catch (e) {}
    try { if (typeof body.toRaw === "function") return sdk.asString(body.toRaw()); } catch (e) {}
    try { return sdk.asString(body); } catch (e) {}
    return String(body);
  };
  const respHeaderVal = (res, name) => {
    const headers = (res.response.getHeaders && res.response.getHeaders()) || {};
    const lower = name.toLowerCase();
    for (const k in headers) if (k.toLowerCase() === lower) return (headers[k] || []).join(", ");
    return undefined;
  };

  // Each attempt: a description + a function that mutates the spec.
  const attempts = [
    ["Host: evil", (s) => s.setHeader("Host", EVIL)],
    ["X-Forwarded-Host: evil", (s) => s.setHeader("X-Forwarded-Host", EVIL)],
    ["X-Host: evil", (s) => s.setHeader("X-Host", EVIL)],
    ["X-Forwarded-Server: evil", (s) => s.setHeader("X-Forwarded-Server", EVIL)],
    ["Host duplicate", (s) => { s.setHeader("Host", request.getHost()); s.setHeader("X-Forwarded-Host", EVIL); }],
  ];

  for (const [how, mutate] of attempts) {
    let res;
    try {
      const spec = request.toSpec();
      mutate(spec);
      res = await sdk.requests.send(spec);
    } catch (e) { continue; }

    const loc = respHeaderVal(res, "location") || "";
    const body = bodyToString(res.response.getBody());
    const inLoc = loc.indexOf(EVIL) !== -1;
    const inBody = body.indexOf(EVIL) !== -1;
    if (inLoc || inBody) {
      sdk.console.log(`[HostHeader] ${how} reflected in ${inLoc ? "Location" : "body"}`);
      await sdk.findings.create({
        title: `Host header injection — ${how}`,
        description:
          `${request.getMethod()} ${request.getPath()} on ${request.getHost()} reflected the poisoned ` +
          `host "${EVIL}" in the ${inLoc ? `Location header (${loc})` : "response body"} using ${how}.\n\n` +
          `Escalation: password-reset link poisoning (links point to attacker host), web-cache ` +
          `poisoning, and SSRF via routing. Fix: validate Host against an allow-list; build absolute ` +
          `URLs from a server-side configured domain, not the request Host.`,
        reporter: "Active: Host Header Injection",
        request: res.request,
      });
      return;
    }
  }
  sdk.console.log("Host Header: no reflection of injected host.");
}

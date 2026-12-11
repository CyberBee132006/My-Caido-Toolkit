/**
 * ============================================================================
 *  ACTIVE WORKFLOW — CORS Active Test
 * ============================================================================
 *  WHAT IT DOES
 *    Re-sends the selected request with a series of attacker-controlled Origin
 *    header values and checks whether the server REFLECTS them in
 *    Access-Control-Allow-Origin (especially with Allow-Credentials: true).
 *    This turns the passive CORS detector's "maybe" into a confirmed finding.
 *
 *  ORIGIN TESTS (the classic trust-check bypasses)
 *    - a fully attacker-controlled origin        -> blanket reflection
 *    - "null"                                     -> sandboxed-iframe attack
 *    - target.com.evil.com                        -> suffix match bug
 *    - targetevil.com / evil-target.com           -> substring/prefix bug
 *
 *  HOW TO RUN
 *    Right-click request -> Run workflow -> CORS Active Test.
 *
 *  @param {HttpInput} input
 *  @param {SDK} sdk
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) { sdk.console.log("CORS Test: no request."); return; }

  const host = request.getHost();
  const base = host.replace(/^www\./, "");

  const origins = [
    `https://evil-oob.example`,
    `null`,
    `https://${base}.evil-oob.example`,   // suffix trust bug
    `https://evil${base}`,                // prefix/substring bug
    `https://${base}.evil.com`,
    `http://${base}`,                     // scheme downgrade check
  ];

  const respHeaderVal = (res, name) => {
    const headers = (res.response.getHeaders && res.response.getHeaders()) || {};
    const lower = name.toLowerCase();
    for (const k in headers) if (k.toLowerCase() === lower) return (headers[k] || []).join(", ");
    return undefined;
  };

  for (const origin of origins) {
    let res;
    try {
      const spec = request.toSpec();
      spec.setHeader("Origin", origin);
      res = await sdk.requests.send(spec);
    } catch (e) { continue; }

    const acao = respHeaderVal(res, "access-control-allow-origin");
    const acac = (respHeaderVal(res, "access-control-allow-credentials") || "").toLowerCase();
    if (!acao) continue;

    const reflected = acao === origin || (origin === "null" && acao.toLowerCase() === "null");
    if (reflected) {
      const withCreds = acac === "true";
      sdk.console.log(`[CORS] reflected Origin "${origin}" (creds=${acac})`);
      await sdk.findings.create({
        title: withCreds
          ? `CORS: arbitrary origin reflected WITH credentials — param-free account data theft`
          : `CORS: arbitrary origin reflected (${origin})`,
        description:
          `${request.getMethod()} ${request.getPath()} on ${host} reflected the attacker Origin ` +
          `"${origin}" in Access-Control-Allow-Origin, with Allow-Credentials: ${acac || "(absent)"}.\n\n` +
          (withCreds
            ? `CRITICAL: any malicious web page can read this user's authenticated responses ` +
              `cross-origin. PoC: a page on the evil origin does fetch(target,{credentials:'include'}) ` +
              `and reads the body.`
            : `The server trusts arbitrary origins. Low/medium unless sensitive data is served.`) +
          `\n\nFix: validate Origin against an exact allow-list; never reflect it; never pair reflection ` +
          `with credentials.`,
        reporter: "Active: CORS Test",
        request: res.request,
      });
      return;
    }
  }
  sdk.console.log("CORS Test: no arbitrary-origin reflection found.");
}

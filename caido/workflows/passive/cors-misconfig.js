/**
 * ============================================================================
 *  PASSIVE WORKFLOW — CORS Misconfiguration Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Checks CORS response headers for dangerous combinations:
 *      1. Access-Control-Allow-Origin reflects the request Origin, AND
 *         Access-Control-Allow-Credentials: true   -> any site can read the
 *         victim's authenticated responses (account takeover-grade).
 *      2. Access-Control-Allow-Origin: *  with credentials (browsers block this,
 *         but it still signals a broken policy).
 *      3. ACAO reflects arbitrary Origin (trusts any site).
 *      4. "null" origin allowed (reachable via sandboxed iframe / data: URIs).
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

  const reqHeader = (name) => {
    const h = request.getHeader && request.getHeader(name);
    return h && h.length ? h[0] : undefined;
  };
  const respHeaderVal = (name) => {
    const headers = (response.getHeaders && response.getHeaders()) || {};
    const lower = name.toLowerCase();
    for (const k in headers) if (k.toLowerCase() === lower) return (headers[k] || []).join(", ");
    return undefined;
  };

  const acao = respHeaderVal("access-control-allow-origin");
  if (!acao) return; // no CORS headers -> nothing to assess here

  const acac = (respHeaderVal("access-control-allow-credentials") || "").toLowerCase();
  const origin = reqHeader("Origin");
  const withCreds = acac === "true";

  let severity = null;
  let why = "";

  if (acao === "*" && withCreds) {
    severity = "High";
    why = "ACAO is '*' together with Allow-Credentials: true — a broken, contradictory policy.";
  } else if (origin && acao === origin && withCreds) {
    severity = "Critical";
    why = `ACAO reflects the request Origin (${origin}) AND credentials are allowed — any ` +
          `attacker-controlled site can read this user's authenticated responses.`;
  } else if (origin && acao === origin) {
    severity = "Medium";
    why = `ACAO reflects the request Origin (${origin}) without validation — test whether an ` +
          `arbitrary attacker origin is also reflected (then it's exploitable).`;
  } else if (acao.toLowerCase() === "null") {
    severity = "Medium";
    why = "ACAO allows the 'null' origin, reachable from sandboxed iframes / data: URIs.";
  } else if (acao === "*") {
    severity = "Low";
    why = "ACAO is '*' (no credentials) — usually fine for public data, but confirm nothing " +
          "sensitive is served cross-origin.";
  }

  if (!severity) return;
  sdk.console.log(`[CORS] ${request.getPath()} ACAO=${acao} creds=${acac} -> ${severity}`);

  await sdk.findings.create({
    title: `CORS misconfiguration (${severity})`,
    description:
      `${request.getMethod()} ${request.getPath()} on ${request.getHost()}\n` +
      `  Access-Control-Allow-Origin: ${acao}\n` +
      `  Access-Control-Allow-Credentials: ${acac || "(absent)"}\n` +
      `  Request Origin: ${origin || "(none sent)"}\n\n${why}\n\n` +
      `Confirm with the Active "CORS Test" workflow (send an evil Origin and see if it's ` +
      `reflected). Fix: use an allow-list of exact origins; never reflect Origin blindly; ` +
      `never combine '*' or reflected origin with credentials.`,
    reporter: "Passive: CORS Misconfiguration",
    request: request,
  });
}

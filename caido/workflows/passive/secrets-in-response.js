/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Secrets / Sensitive Data in Responses
 * ============================================================================
 *  WHAT IT DOES
 *    Scans response bodies (and headers) for hard-coded secrets and sensitive
 *    data: cloud keys, API tokens, private keys, JWTs, and PII patterns. These
 *    map to OWASP "Cryptographic Failures" / "Sensitive Data Exposure".
 *
 *    JS bundles are a goldmine — this fires on text/JS/JSON responses, which is
 *    exactly where front-end code leaks keys.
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

  const ctype = (headerVal(response, "content-type") || "").toLowerCase();
  // Scan text-ish bodies where secrets commonly appear.
  if (!/(html|json|javascript|text|xml|plain)/.test(ctype) && ctype !== "") return;

  const body = bodyToString(response.getBody());
  if (!body) return;

  // Pattern name -> regex. Kept tight to limit false positives.
  const patterns = [
    ["AWS Access Key ID", /\b(AKIA|ASIA)[0-9A-Z]{16}\b/],
    ["AWS Secret Access Key", /aws_secret_access_key\s*[=:]\s*['"][0-9a-zA-Z/+]{40}['"]/i],
    ["Google API Key", /\bAIza[0-9A-Za-z\-_]{35}\b/],
    ["Google OAuth token", /\bya29\.[0-9A-Za-z\-_]+\b/],
    ["Slack Token", /\bxox[baprs]-[0-9A-Za-z-]{10,48}\b/],
    ["Slack Webhook", /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9+/]{44,}/],
    ["GitHub Token", /\bgh[pousr]_[0-9A-Za-z]{36,}\b/],
    ["Stripe Live Key", /\bsk_live_[0-9a-zA-Z]{24,}\b/],
    ["Twilio Key", /\bSK[0-9a-fA-F]{32}\b/],
    ["Private Key block", /-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/],
    ["JSON Web Token (JWT)", /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/],
    ["Generic api_key assignment", /(api[_-]?key|apikey|secret|passwd|password|token)['"]?\s*[:=]\s*['"][^'"\s]{8,}['"]/i],
    ["Authorization header value", /authorization['"]?\s*[:=]\s*['"](bearer|basic)\s+[^'"\s]{8,}['"]/i],
  ];

  const hits = [];
  for (const [name, re] of patterns) {
    const m = body.match(re);
    if (m) {
      // Redact the match so the finding doesn't itself store the full secret in cleartext.
      const sample = m[0].length > 16 ? m[0].slice(0, 6) + "…" + m[0].slice(-4) : m[0];
      hits.push(`${name}  (e.g. ${sample})`);
    }
  }

  if (hits.length === 0) return;
  sdk.console.log(`[Secrets] ${request.getPath()} -> ${hits.length} potential secret(s)`);

  await sdk.findings.create({
    title: `Possible secret(s) exposed in response (${hits.length})`,
    description:
      `The response for ${request.getMethod()} ${request.getPath()} on ${request.getHost()} ` +
      `appears to contain secrets / sensitive data:\n  - ${hits.join("\n  - ")}\n\n` +
      `Verify manually (some may be false positives). If real: rotate the credential immediately, ` +
      `remove it from client-delivered code, and move it server-side. OWASP: Cryptographic Failures.`,
    reporter: "Passive: Secrets in Response",
    request: request,
  });
}

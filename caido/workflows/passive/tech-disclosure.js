/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Technology / Version Disclosure
 * ============================================================================
 *  WHAT IT DOES
 *    Reports response headers that disclose server software and versions
 *    (Server, X-Powered-By, X-AspNet-Version, X-Generator, Via, etc.). Version
 *    disclosure lets an attacker look up known CVEs for the exact stack.
 *    Low severity on its own, but valuable recon and an easy misconfig to report.
 *
 *  NOISE CONTROL
 *    Only reports when a version number or a notable banner is present, and only
 *    once-ish per host/path pattern (best-effort; see note in INSTALL about the
 *    Check Finding node for deduplication).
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

  const val = (name) => {
    const headers = (response.getHeaders && response.getHeaders()) || {};
    const lower = name.toLowerCase();
    for (const k in headers) if (k.toLowerCase() === lower) return (headers[k] || []).join(", ");
    return undefined;
  };

  const interesting = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-drupal-cache", "x-runtime", "via", "x-served-by"];
  const found = [];
  for (const h of interesting) {
    const v = val(h);
    if (v) found.push({ h, v });
  }

  // Require at least one banner that includes a version-like number to reduce noise.
  const hasVersion = found.some((f) => /\d+\.\d+/.test(f.v));
  if (!found.length || !hasVersion) {
    if (found.length) sdk.console.log(`[Tech] ${request.getHost()} -> ${found.map(f=>`${f.h}: ${f.v}`).join(" | ")}`);
    return;
  }

  await sdk.findings.create({
    title: "Technology / version disclosure in headers",
    description:
      `${request.getHost()} discloses stack details:\n` +
      found.map((f) => `  - ${f.h}: ${f.v}`).join("\n") +
      `\n\nUse this to look up known CVEs for the exact versions. Fix: strip or genericise ` +
      `these headers (e.g. 'server_tokens off;' in nginx, remove X-Powered-By).`,
    reporter: "Passive: Technology Disclosure",
    request: request,
  });
}

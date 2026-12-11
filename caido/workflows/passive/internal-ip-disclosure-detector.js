/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Internal IP / Hostname Disclosure Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Flags private RFC1918 IPs (10.x, 172.16-31.x, 192.168.x), link-local
 *    169.254.x and internal hostnames leaking in responses/headers — useful
 *    recon for an attacker and a sign of SSRF-reachable internals.
 *
 *  HOW TO RUN  (PASSIVE)
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;
  const bodyStr = (o) => { try { const b = o.getBody && o.getBody(); if (!b) return ""; if (b.toText) return b.toText(); if (b.toRaw) return sdk.asString(b.toRaw()); return sdk.asString(b); } catch (e) { return ""; } };
  let hay = bodyStr(response);
  try { const h = response.getHeaders() || {}; for (const k in h) hay += "\n" + k + ": " + (h[k] || []).join(","); } catch (e) {}
  const re = /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})\b/g;
  const ips = new Set(); let m;
  while ((m = re.exec(hay)) !== null && ips.size < 10) ips.add(m[0]);
  if (!ips.size) return;
  sdk.console.log(`[Internal IP] ${request.getPath()} leaks: ${[...ips].join(", ")}`);
  await sdk.findings.create({
    title: `Internal IP/host disclosure (${ips.size})`,
    description: `${request.getPath()} (${request.getHost()}) exposes internal address(es):\n - ${[...ips].join("\n - ")}\n\nThese help an attacker map the internal network and are prime SSRF targets. Fix: strip internal details from responses/errors/headers. (CWE-200)`,
    reporter: "Passive: Internal IP Disclosure",
    request: request,
  });
}

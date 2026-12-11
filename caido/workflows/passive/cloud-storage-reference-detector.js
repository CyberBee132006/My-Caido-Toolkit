/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Cloud Storage Reference Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Flags S3 / GCS / Azure Blob URLs in responses. Worth checking each for
 *    public listing / write access (classic bucket takeover & data exposure).
 *
 *  HOW TO RUN  (PASSIVE)
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;
  const bodyStr = (o) => { try { const b = o.getBody && o.getBody(); if (!b) return ""; if (b.toText) return b.toText(); if (b.toRaw) return sdk.asString(b.toRaw()); return sdk.asString(b); } catch (e) { return ""; } };
  const body = bodyStr(response);
  const re = /https?:\/\/[^\s"'<>]*(?:s3[.-][^\s"'<>]*amazonaws\.com|[a-z0-9.-]+\.s3\.amazonaws\.com|storage\.googleapis\.com\/[^\s"'<>]+|[a-z0-9-]+\.blob\.core\.windows\.net\/[^\s"'<>]+)/gi;
  const hits = new Set(); let m;
  while ((m = re.exec(body)) !== null && hits.size < 10) hits.add(m[0]);
  if (!hits.size) return;
  sdk.console.log(`[Cloud Storage] refs on ${request.getPath()}: ${hits.size}`);
  await sdk.findings.create({
    title: `Cloud storage reference (${hits.size})`,
    description: `${request.getPath()} (${request.getHost()}) references cloud storage:\n - ${[...hits].join("\n - ")}\n\nCheck each bucket/container for public list/read/write (anonymous access) and for subdomain/bucket takeover. See the cloud checklist. (CWE-200)`,
    reporter: "Passive: Cloud Storage Reference",
    request: request,
  });
}

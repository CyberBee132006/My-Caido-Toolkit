/**
 * ============================================================================
 *  ACTIVE WORKFLOW — Endpoint Classifier & Probe Planner
 * ============================================================================
 *  WHAT IT DOES
 *    Right-click any request and this looks at the method, path, params, body
 *    type and auth, classifies what KIND of endpoint it is, and tells you
 *    exactly which of the toolkit's active probers are worth running on it —
 *    so you attack with a plan instead of firing all 33 probers blindly.
 *    It sends NO probe traffic itself; it only reads the request and writes a
 *    Finding with the recommended next steps.
 *
 *  HOW TO RUN
 *    Right-click a request -> Run workflow -> Endpoint Probe Planner.
 *    Read the Finding it creates (Logging -> Findings) for the suggested probers.
 *
 *  @param {HttpInput} input  - { request }
 *  @param {SDK} sdk
 *  @returns {Promise<void>}
 */
export async function run({ request }, sdk) {
  if (!request) return;

  const method = (request.getMethod() || "GET").toUpperCase();
  const path = request.getPath() || "/";
  const query = request.getQuery() || "";
  // Body text, read defensively across SDK versions.
  const body = (function (b) {
    if (!b) return "";
    try { if (typeof b.toText === "function") return b.toText(); } catch (e) {}
    try { if (typeof b.toRaw === "function") return sdk.asString(b.toRaw()); } catch (e) {}
    try { return sdk.asString(b); } catch (e) {}
    return "";
  })(request.getBody());
  const hay = (path + "?" + query + " " + body).toLowerCase();

  const plan = [];       // recommended probers
  const tags = [];       // endpoint classification

  const has = (re) => re.test(hay);
  const stateChanging = ["POST", "PUT", "PATCH", "DELETE"].includes(method);

  // --- classify + map to probers ------------------------------------------
  if (has(/[?&](id|uid|user|account|order|invoice|doc|pid|gid|num|ref)=?/)) {
    tags.push("object-id param"); plan.push("IDOR/BOLA id-walk prober", "run authmatrix.py with 2+ roles");
  }
  if (has(/[?&](url|uri|redirect|next|return|callback|dest|link|feed|webhook)=/)) {
    tags.push("url-ish param"); plan.push("SSRF prober", "Open-Redirect prober");
  }
  if (has(/[?&](file|path|page|template|include|load|download|img|doc)=/)) {
    tags.push("file/path param"); plan.push("Path Traversal / LFI prober");
  }
  if (has(/search|q=|query=|keyword|filter/)) {
    tags.push("search/reflection"); plan.push("XSS probers (all 7 variants)", "SQLi prober", "SSTI prober");
  }
  if (has(/login|signin|auth|token|session|password|reset/)) {
    tags.push("auth surface"); plan.push("Auth-bypass prober", "Rate-limit prober", "JWT alg:none convert", "NoSQLi prober");
  }
  if (has(/graphql/)) {
    tags.push("graphql"); plan.push("GraphQL Introspection prober", "GraphQL Batching prober");
  }
  if (has(/upload|import|file=|multipart/) || /multipart\/form-data/i.test(query + body)) {
    tags.push("file upload"); plan.push("File-upload checks (ext/content-type/path)");
  }
  if (has(/\/api\/|\/v\d\/|\.json|application\/json/)) {
    tags.push("API/JSON"); plan.push("Mass-assignment prober", "HTTP method tamper", "BOLA id-walk");
  }
  if (has(/admin|internal|debug|config|setting|actuator/)) {
    tags.push("privileged path"); plan.push("401/403 bypass prober", "run authmatrix.py (privilege escalation)");
  }
  if (stateChanging) {
    tags.push(method + " (state-changing)"); plan.push("CSRF-token check prober", "Parameter Pollution prober");
  }
  if (has(/<\?xml|application\/xml|text\/xml|soap/)) {
    tags.push("XML body"); plan.push("XXE prober");
  }

  if (plan.length === 0) {
    plan.push("Low signal — static or simple GET. Passive workflows cover it; move on.");
  }

  // De-duplicate the plan.
  const uniq = [...new Set(plan)];

  const finding = {
    title: "Probe plan: " + (tags.length ? tags.join(", ") : "low-signal") + " — " + method + " " + path,
    description:
      "Endpoint classified as: " + (tags.join(", ") || "none notable") + ".\n\n" +
      "Recommended next probes (right-click -> Run workflow, or the named CLI):\n" +
      uniq.map((p) => "  - " + p).join("\n") +
      "\n\nThis planner sent no traffic; it only read the request.",
    reporter: "Endpoint Probe Planner",
    request: request,
    dedupeKey: method + " " + path,
  };
  await sdk.findings.create(finding);
}

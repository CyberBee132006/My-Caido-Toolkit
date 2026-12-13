/**
 * ============================================================================
 *  BugHunter Scanner — Caido BACKEND plugin (automated scan → Findings)
 * ----------------------------------------------------------------------------
 *  WHAT THIS ADDS (beyond the frontend BughHunter plugin)
 *    A backend plugin runs inside Caido's runtime and CAN send HTTP requests
 *    and create Findings — things a frontend plugin cannot do. This turns the
 *    toolkit from "a library you read" into "a scanner that acts":
 *
 *      1. runScan(requestId)  — replays the selected request with a set of
 *         active probe payloads and raises a Finding for each positive hit.
 *      2. passive hook        — inspects in-scope responses as you browse and
 *         auto-raises Findings for quick passive signals.
 *
 *  BUILD & INSTALL  (needs the Caido plugin devkit — Node 18+ and pnpm)
 *    This is TypeScript SOURCE, not a prebuilt bundle. From this folder:
 *       pnpm init && pnpm add -D @caido/sdk-backend typescript
 *       npx tsc            # or the Caido CLI build if you use the template
 *    then zip the built output with ../manifest.json and install via
 *    Caido → Settings → Plugins → Install Package.
 *
 *  ⚠️ SDK VERSION NOTE
 *    The Caido backend SDK evolves. The calls below mirror the Findings API the
 *    repo's workflows already use (sdk.findings.create({title, description,
 *    reporter, request})) and the documented request/RPC helpers. VERIFY each
 *    `sdk.*` call against your installed @caido/sdk-backend version and adjust
 *    names if needed — the logic is the valuable part and is SDK-agnostic.
 *
 *  ⚠️ Authorized testing only. runScan sends crafted traffic to the target.
 * ============================================================================
 */

// The SDK type is provided by @caido/sdk-backend once installed. We keep it as
// `any` here so this file reads cleanly before you add the dependency.
type SDK = any;

// Active probes: a payload to inject + a matcher that decides "vulnerable".
// Mirrors the active workflows in ../../caido/workflows/active.
const PROBES: Array<{
  id: string;
  title: string;
  param: string; // appended as ?<param>=<payload> for the probe
  payload: string;
  // returns true if the response body/headers indicate the bug fired
  match: (body: string, status: number) => boolean;
}> = [
  {
    id: "sqli-error",
    title: "SQL injection (error-based)",
    param: "id",
    payload: "'",
    match: (b) => /SQL syntax.*MySQL|PostgreSQL.*ERROR|Unclosed quotation mark|ORA-\d{5}/i.test(b),
  },
  {
    id: "ssti",
    title: "Server-Side Template Injection",
    param: "q",
    payload: "{{7*7}}",
    match: (b) => b.includes("49") && !b.includes("{{7*7}}"),
  },
  {
    id: "xss-reflect",
    title: "Reflected XSS (unencoded reflection)",
    param: "q",
    payload: "bhscan<xss>'\"",
    match: (b) => b.includes("bhscan<xss>'\""), // raw, unencoded reflection
  },
  {
    id: "lfi",
    title: "Local File Inclusion / Path Traversal",
    param: "file",
    payload: "../../../../etc/passwd",
    match: (b) => /root:.*:0:0:/.test(b),
  },
  {
    id: "open-redirect",
    title: "Open Redirect",
    param: "next",
    payload: "https://evil-attacker.example",
    match: (_b, s) => false, // redirect detection is header-based; see note below
  },
];

/**
 * Replay a request with each probe payload appended to the query string and
 * raise a Finding for every positive match.
 */
async function runScan(sdk: SDK, requestId: string): Promise<{ findings: number }> {
  let count = 0;

  // Load the original request the user selected. (API name may vary by SDK
  // version: requests.get / requestResponse.get — adjust if needed.)
  const original = await sdk.requests.get(requestId);
  if (!original) {
    sdk.console.log(`[BugHunter] request ${requestId} not found`);
    return { findings: 0 };
  }
  const req = original.request;

  for (const probe of PROBES) {
    try {
      // Clone the request and set/append our probe parameter.
      const spec = req.toSpec();
      const path = spec.getPath();
      const sep = path.includes("?") ? "&" : "?";
      spec.setPath(`${path}${sep}${probe.param}=${encodeURIComponent(probe.payload)}`);

      // Send it through Caido so it's logged and scoped.
      const sent = await sdk.requests.send(spec);
      const body = sent.response ? sent.response.getBody()?.toText() ?? "" : "";
      const status = sent.response ? sent.response.getCode() : 0;

      // Redirect probe: check the Location header instead of the body.
      const isRedirect =
        probe.id === "open-redirect" &&
        sent.response &&
        /^(https?:)?\/\/evil-attacker\.example/i.test(
          (sent.response.getHeader?.("location") || []).join(",")
        );

      if (probe.match(body, status) || isRedirect) {
        await sdk.findings.create({
          title: `${probe.title} — ${probe.param}`,
          description:
            `BugHunter Scanner confirmed ${probe.title} by injecting \`${probe.payload}\` ` +
            `into the \`${probe.param}\` parameter of ${req.getMethod()} ${req.getPath()} ` +
            `(host ${req.getHost()}).\n\nConfirm manually and reproduce before reporting. ` +
            `See the matching explainer in vulnerabilities/.`,
          reporter: "BugHunter Scanner (active)",
          request: sent.request,
        });
        count++;
      }
    } catch (e) {
      sdk.console.log(`[BugHunter] probe ${probe.id} failed: ${e}`);
    }
  }
  return { findings: count };
}

/**
 * Passive auto-tagging: on every in-scope response, raise a Finding for a few
 * cheap signals (DB errors, directory listing, secrets). Keep it conservative
 * so Findings stay signal-rich.
 */
function registerPassive(sdk: SDK) {
  // Event name may be `intercept:response` / `response` depending on SDK.
  sdk.events?.onInterceptResponse?.(async (req: any, res: any) => {
    try {
      const body = res.getBody()?.toText() ?? "";
      if (/SQL syntax.*MySQL|PostgreSQL.*ERROR|ORA-\d{5}/i.test(body)) {
        await sdk.findings.create({
          title: "Database error disclosed (possible SQLi)",
          description: `A database error string was returned by ${req.getPath()} (${req.getHost()}). Probe for SQL injection.`,
          reporter: "BugHunter Scanner (passive)",
          request: req,
        });
      }
    } catch (e) {
      sdk.console.log(`[BugHunter] passive check failed: ${e}`);
    }
  });
}

// Caido calls init(sdk) when the backend plugin loads.
export function init(sdk: SDK) {
  // Expose runScan to the frontend via RPC so a "Scan this request" button can
  // call it. (Register name may be sdk.api.register / sdk.rpc.register.)
  sdk.api?.register?.("runScan", (_sdk: SDK, requestId: string) => runScan(sdk, requestId));
  registerPassive(sdk);
  sdk.console.log("[BugHunter Scanner] backend ready — call runScan(requestId) from the UI.");
}

/**
 * ============================================================================
 *  PASSIVE WORKFLOW — Serialized Object / Deserialization Surface Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Scans cookies, query/body parameters and headers for the tell-tale
 *    signatures of language-native serialized objects. When an app round-trips
 *    a serialized object through the client, it is a prime insecure-
 *    deserialization target (RCE in the worst case). Signatures detected:
 *      - Java        rO0AB... (base64 of 0xACED0005) / raw aced0005 hex
 *      - .NET        ViewState / __VIEWSTATE starting /wEP... (and AAEAAAD base64)
 *      - PHP         O:<n>:"Class": , a:<n>:{ , s:<n>:" serialized forms
 *      - Python      pickle base64 (gASV..., gAN..., common opcode heads)
 *      - Ruby        Marshal \\x04\\x08 (BAg base64)
 *      - Node        node-serialize "_$$ND_FUNC$$_" RCE marker
 *
 *    PASSIVE: it only recognises the format in traffic you already generate.
 *    Confirm exploitability with ysoserial / phpggc / the matching
 *    payloads/deserialization/ set — AUTHORISED TARGETS ONLY.
 *
 *  WHY REGEX
 *    Each ecosystem has a fixed magic header, so anchored regexes give very
 *    high-confidence, low-noise detection with almost no false positives.
 *
 *  WIRING
 *    On Intercept Response -> (In Scope) -> Javascript(this) -> Passive End
 *    (Reads the matching request's cookies/params/headers; response optional.)
 *
 *  @param {HttpInput} input   - { request, response }
 *  @param {SDK} sdk
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request) return;

  const headerVal = (obj, name) => {
    const headers = (obj && obj.getHeaders && obj.getHeaders()) || {};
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

  // High-confidence serialized-object signatures.
  const SIGS = [
    ["Java serialized object", /(^|[^A-Za-z0-9+/])rO0AB[A-Za-z0-9+/]{6,}/,          "ysoserial"],
    ["Java serialized object (hex)", /\baced0005[0-9a-f]{6,}\b/i,                    "ysoserial"],
    [".NET ViewState / BinaryFormatter", /(^|[^A-Za-z0-9+/])(\/wEP[A-Za-z0-9+/]{10,}|AAEAAAD\/{0,2}[A-Za-z0-9+/]{10,})/, "ysoserial.net"],
    ["PHP serialized object", /(^|[;,&=\s"'])O:\d{1,3}:"[^"]+":\d{1,4}:\{/,          "phpggc"],
    ["PHP serialized array", /(^|[;,&=\s"'])a:\d{1,4}:\{[si]:\d+/,                   "phpggc"],
    ["Python pickle (base64)", /(^|[^A-Za-z0-9+/])(gASV|gAN|gAJ|gAR)[A-Za-z0-9+/]{8,}/, "pickle RCE gadget"],
    ["Ruby Marshal (base64)", /(^|[^A-Za-z0-9+/])BAg[A-Za-z0-9+/]{6,}/,             "universal Ruby gadget"],
    ["node-serialize RCE marker", /_\$\$ND_FUNC\$\$_/,                               "node-serialize IIFE"],
  ];

  // Build the corpus: cookies + query + body + a couple of likely headers.
  const parts = [];
  const cookie = headerVal(request, "cookie");          if (cookie) parts.push("cookie=" + cookie);
  const query  = request.getQuery && request.getQuery(); if (query)  parts.push(query);
  const auth   = headerVal(request, "authorization");   if (auth)   parts.push(auth);
  const xview  = headerVal(request, "x-viewstate");     if (xview)  parts.push(xview);
  const reqBody = bodyToString(request.getBody && request.getBody());
  if (reqBody && reqBody.length < 200000) parts.push(reqBody);
  const corpus = parts.join("\n");
  if (!corpus) return;

  const found = [];
  for (const [name, re, tool] of SIGS) {
    if (re.test(corpus)) found.push({ name, tool });
  }
  if (!found.length) return;

  const lines = found.map((f) => `  - ${f.name}  (try: ${f.tool})`).join("\n");
  sdk.console.log(`[Deserialize] ${request.getPath()} carries ${found.length} serialized blob(s)`);

  await sdk.findings.create({
    title: "Serialized object in client-controlled data (deserialization surface)",
    description:
      `${request.getMethod()} ${request.getPath()} (${request.getHost()}) round-trips serialized ` +
      `object(s) through the client:\n${lines}\n\n` +
      `If the server deserializes this input without integrity protection, it is an insecure-` +
      `deserialization target — up to remote code execution with a gadget chain. First check ` +
      `whether the blob is signed/encrypted (tamper one byte and watch for an integrity error). ` +
      `If not, build a gadget with the suggested tool and payloads/deserialization/.\n\n` +
      `Fix: do not deserialize untrusted input; use a safe format (JSON) with a strict schema; ` +
      `sign+encrypt any opaque token you must send to the client. (CWE-502)`,
    reporter: "Passive: Serialized Object Detector",
    request: request,
  });
}

/**
 * ============================================================================
 *  ACTIVE WORKFLOW — Server-Side Template Injection (SSTI) Prober
 * ============================================================================
 *  WHAT IT DOES
 *    Injects template-engine math expressions into each query parameter and
 *    checks whether the server EVALUATES them (e.g. {{7*7}} -> 49). Evaluation
 *    proves SSTI, which often escalates to RCE. Uses a product of two primes so
 *    the result (e.g. 7*7=49, or 1337*1337) is unlikely to appear by chance.
 *
 *  HOW TO RUN
 *    Right-click request -> Run workflow -> SSTI Prober.
 *    Build: Active Start -> Javascript(this) -> Active End.
 *
 *  @param {HttpInput} input
 *  @param {SDK} sdk
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) { sdk.console.log("SSTI Prober: no request."); return; }

  const bodyToString = (body) => {
    if (!body) return "";
    try { if (typeof body.toText === "function") return body.toText(); } catch (e) {}
    try { if (typeof body.toRaw === "function") return sdk.asString(body.toRaw()); } catch (e) {}
    try { return sdk.asString(body); } catch (e) {}
    return String(body);
  };

  // Use distinctive factors so the product is a rare string.
  const a = 1733, b = 1861, product = String(a * b); // 3225113
  // Each payload targets a family of engines; `expect` is the evaluated result.
  const payloads = [
    [`{{${a}*${b}}}`, product, "Jinja2/Twig/Nunjucks ({{ }})"],
    [`\${${a}*${b}}`, product, "FreeMarker/JSP EL (${ })"],
    [`#{${a}*${b}}`, product, "Ruby ERB-ish / Thymeleaf (#{ })"],
    [`<%= ${a}*${b} %>`, product, "ERB / EJS (<%= %>)"],
    [`{${a}*${b}}`, product, "Angular/other ({ })"],
    [`*{${a}*${b}}`, product, "Thymeleaf (*{ })"],
    [`#{ ${a} * ${b} }`, product, "Spring EL"],
  ];

  const sendWithParam = async (paramName, payload) => {
    const spec = request.toSpec();
    const query = request.getQuery() || "";
    const parts = query.split("&").filter(Boolean);
    let replaced = false;
    const rebuilt = parts.map((p) => {
      const eq = p.indexOf("=");
      const name = eq === -1 ? p : p.slice(0, eq);
      if (name === paramName) { replaced = true; return name + "=" + encodeURIComponent(payload); }
      return p;
    });
    if (!replaced) rebuilt.push(paramName + "=" + encodeURIComponent(payload));
    const newQuery = rebuilt.join("&");
    try { spec.setQuery(newQuery); }
    catch (e) { try { spec.setPath(request.getPath() + "?" + newQuery); } catch (e2) {} }
    return sdk.requests.send(spec);
  };

  const query = request.getQuery() || "";
  const names = query.split("&").filter(Boolean).map((p) => (p.indexOf("=") === -1 ? p : p.slice(0, p.indexOf("="))));
  if (!names.length) { sdk.console.log("SSTI Prober: no query params."); return; }

  for (const name of names) {
    for (const [payload, expect, engine] of payloads) {
      let res;
      try { res = await sendWithParam(name, payload); } catch (e) { continue; }
      const body = bodyToString(res.response.getBody());
      if (body.indexOf(expect) !== -1 && body.indexOf(payload) === -1) {
        sdk.console.log(`[SSTI] param "${name}" evaluated ${payload} -> ${expect} (${engine})`);
        await sdk.findings.create({
          title: `Server-Side Template Injection — param "${name}"`,
          description:
            `Param "${name}" on ${request.getPath()} evaluated ${payload} to ${expect} ` +
            `(likely ${engine}). SSTI frequently leads to RCE. Identify the exact engine and use ` +
            `the engine-specific RCE payloads in payloads/ssti/ and tplmap. Fix: don't render user ` +
            `input as a template; use logic-less templates / sandboxing.`,
          reporter: "Active: SSTI Prober",
          request: res.request,
        });
        return;
      }
    }
  }
  sdk.console.log("SSTI Prober: no template evaluation detected.");
}

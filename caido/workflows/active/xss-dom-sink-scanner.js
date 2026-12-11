/**
 * ============================================================================
 *  ACTIVE WORKFLOW — XSS Variant: DOM Sink Scanner
 * ============================================================================
 *  WHAT IT DOES
 *    Fetches the response and scans the inline/linked JS for dangerous DOM sinks
 *    (innerHTML, outerHTML, document.write, eval, setTimeout(string),
 *    location=, insertAdjacentHTML, jQuery .html()) fed by attacker-controllable
 *    sources (location.hash/search, document.URL, referrer, postMessage,
 *    name). This finds DOM-XSS that reflection tests miss (payload never hits
 *    the server). Reports sink+source pairs to inspect.
 *
 *  HOW TO RUN  (ACTIVE — right-click a request)
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) { sdk.console.log("no request"); return; }
  const bodyStr = (b) => { try { if (b && b.toText) return b.toText(); if (b && b.toRaw) return sdk.asString(b.toRaw()); return b ? sdk.asString(b) : ""; } catch (e) { return ""; } };
  let res; try { res = await sdk.requests.send(request.toSpec()); } catch (e) { sdk.console.log("DOM scan: send failed"); return; }
  const body = bodyStr(res.response.getBody());
  if (!body) { sdk.console.log("DOM scan: empty body."); return; }

  const sinks = ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "document.writeln", "eval(", "setTimeout(", "setInterval(", "Function(", "location=", "location.href", "location.replace", "$(", ".html(", "dangerouslySetInnerHTML"];
  const sources = ["location.hash", "location.search", "location.href", "document.URL", "document.documentURI", "document.referrer", "window.name", "postMessage", "URLSearchParams"];
  const foundSinks = sinks.filter((s) => body.indexOf(s) !== -1);
  const foundSources = sources.filter((s) => body.indexOf(s) !== -1);
  if (!foundSinks.length || !foundSources.length) { sdk.console.log(`DOM scan: sinks=[${foundSinks.join(",")}] sources=[${foundSources.join(",")}] — need both for DOM-XSS risk.`); return; }

  sdk.console.log(`[XSS/DOM] ${request.getPath()} sinks:${foundSinks.join(",")} sources:${foundSources.join(",")}`);
  await sdk.findings.create({
    title: `Potential DOM-XSS sinks + sources`,
    description: `${request.getPath()} (${request.getHost()}) contains dangerous DOM sink(s): ${foundSinks.join(", ")}\nand attacker-controllable source(s): ${foundSources.join(", ")}.\n\nTrace whether a source flows into a sink without sanitisation (manually or via the browser debugger). Classic DOM-XSS: location.hash -> innerHTML. Fix: use textContent / safe DOM APIs, Trusted Types, DOMPurify. See the XSS explainer (DOM section).`,
    reporter: "Active: XSS DOM Sink Scanner",
    request: res.request,
  });
}

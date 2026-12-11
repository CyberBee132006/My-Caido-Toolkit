/**
 * ============================================================================
 *  ACTIVE WORKFLOW — HTTP Parameter Pollution Prober
 * ============================================================================
 *  WHAT IT DOES
 *    Sends the same parameter twice with different values (?id=1&id=2) and
 *    compares to the single-value baseline. Different back-ends pick first/last/
 *    concatenate — a mismatch can bypass WAFs, auth checks, or business logic.
 *
 *  HOW TO RUN  (ACTIVE — right-click a request)
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) { sdk.console.log("no request"); return; }
  const bodyStr = (b) => { try { if (b && b.toText) return b.toText(); if (b && b.toRaw) return sdk.asString(b.toRaw()); return b ? sdk.asString(b) : ""; } catch (e) { return ""; } };
  const query = request.getQuery() || "";
  const params = query.split("&").filter(Boolean);
  if (!params.length) { sdk.console.log("HPP: no query params."); return; }
  let base; try { base = await sdk.requests.send(request.toSpec()); } catch (e) { sdk.console.log("HPP: baseline failed"); return; }
  const baseLen = bodyStr(base.response.getBody()).length;
  const baseCode = base.response.getCode();
  let hit = false;
  for (const p of params) {
    const name = p.split("=")[0];
    const spec = request.toSpec();
    try { spec.setQuery(query + "&" + name + "=" + Math.random().toString(36).slice(2, 7)); } catch (e) { continue; }
    let res; try { res = await sdk.requests.send(spec); } catch (e) { continue; }
    const len = bodyStr(res.response.getBody()).length;
    const code = res.response.getCode();
    if (code !== baseCode || Math.abs(len - baseLen) > Math.max(40, baseLen * 0.2)) {
      hit = true;
      sdk.console.log(`[HPP] duplicating "${name}" changed response (code ${baseCode}->${code}, len ${baseLen}->${len})`);
      await sdk.findings.create({ title: `HTTP Parameter Pollution effect — "${name}"`, description: `Duplicating "${name}" on ${request.getPath()} (${request.getHost()}) changed the response (status ${baseCode}->${code}, len ${baseLen}->${len}), so the back-end treats duplicates specially. Test for WAF bypass, auth/logic bypass, and inconsistent parsing between proxy and app. Fix: canonicalize/validate duplicate params.`, reporter: "Active: Parameter Pollution", request: res.request });
      break;
    }
  }
  if (!hit) sdk.console.log("HPP: duplicating params caused no notable change.");
}

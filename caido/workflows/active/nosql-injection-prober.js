/**
 * ============================================================================
 *  ACTIVE WORKFLOW — NoSQL Injection Prober
 * ============================================================================
 *  WHAT IT DOES
 *    Tests params for MongoDB-style operator injection ([$ne], [$gt], [$regex])
 *    and JS-string break-outs. Compares the baseline response to the injected
 *    one: a big change in size/status (e.g. auth bypass returning more data) is
 *    a strong NoSQLi signal.
 *
 *  HOW TO RUN  (ACTIVE — right-click a request)
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) { sdk.console.log("no request"); return; }
  const bodyStr = (b) => { try { if (b && b.toText) return b.toText(); if (b && b.toRaw) return sdk.asString(b.toRaw()); return b ? sdk.asString(b) : ""; } catch (e) { return ""; } };
  const params = (request.getQuery() || "").split("&").filter(Boolean).map((p) => p.split("=")[0]);
  if (!params.length) { sdk.console.log("NoSQLi: no query params (try JSON body manually with {\"$ne\":null})."); return; }
  // Baseline
  let base; try { base = await sdk.requests.send(request.toSpec()); } catch (e) { sdk.console.log("NoSQLi: baseline failed"); return; }
  const baseLen = bodyStr(base.response.getBody()).length;
  const baseCode = base.response.getCode();

  // Operator-injection variants (sent as param[$op]=... and as raw value).
  const variants = [
    (n) => `${n}[$ne]=x`,
    (n) => `${n}[$gt]=`,
    (n) => `${n}[$regex]=.*`,
    (n) => `${n}=${encodeURIComponent("' || '1'=='1")}`,
  ];
  let hit = false;
  for (const name of params) for (const mk of variants) {
    const spec = request.toSpec();
    const parts = (request.getQuery() || "").split("&").filter(Boolean).filter((p) => p.split("=")[0] !== name);
    parts.push(mk(name));
    try { spec.setQuery(parts.join("&")); } catch (e) { continue; }
    let res; try { res = await sdk.requests.send(spec); } catch (e) { continue; }
    const len = bodyStr(res.response.getBody()).length;
    const code = res.response.getCode();
    const bigChange = Math.abs(len - baseLen) > Math.max(50, baseLen * 0.25) || (code !== baseCode && code < 500);
    if (bigChange) {
      hit = true;
      sdk.console.log(`[NoSQLi] "${name}" ${mk(name)} -> code ${baseCode}->${code}, len ${baseLen}->${len}`);
      await sdk.findings.create({ title: `Possible NoSQL injection — "${name}"`, description: `Operator injection on "${name}" (${mk(name)}) changed the response markedly (status ${baseCode}->${code}, length ${baseLen}->${len}) on ${request.getPath()} (${request.getHost()}). Could be auth bypass / data exfil. Verify manually and see payloads/nosqli/. Fix: validate types, reject objects where strings are expected.`, reporter: "Active: NoSQL Injection", request: res.request });
      break;
    }
  }
  if (!hit) sdk.console.log("NoSQLi: no significant response change from operator injection.");
}

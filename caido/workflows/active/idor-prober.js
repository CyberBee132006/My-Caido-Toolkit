/**
 * ============================================================================
 *  ACTIVE WORKFLOW — IDOR / BOLA Prober (numeric id walk)
 * ============================================================================
 *  WHAT IT DOES
 *    Finds numeric identifiers in the path or query (…/user/1004, ?id=1004),
 *    requests id-1 and id+1 with the SAME session, and flags any that return
 *    200 with a similar-sized body — i.e. you can read another object. This is
 *    the #1 bug-bounty bug (Broken Object Level Authorization).
 *
 *  HOW TO RUN  (ACTIVE — right-click an AUTHENTICATED request with an id)
 * ============================================================================
 */
export async function run({ request }, sdk) {
  if (!request) { sdk.console.log("no request"); return; }
  const bodyStr = (b) => { try { if (b && b.toText) return b.toText(); if (b && b.toRaw) return sdk.asString(b.toRaw()); return b ? sdk.asString(b) : ""; } catch (e) { return ""; } };
  const path = request.getPath() || "";
  const query = request.getQuery() || "";

  // Collect candidate numeric ids (>=2 digits to avoid pagination noise).
  const candidates = [];
  let m; const pathNum = /\/(\d{2,})(?=\/|$)/g;
  while ((m = pathNum.exec(path)) !== null) candidates.push({ where: "path", val: m[1], idx: m.index });
  query.split("&").filter(Boolean).forEach((p) => { const [n, v] = p.split("="); if (/^\d{2,}$/.test(v || "")) candidates.push({ where: "query", name: n, val: v }); });
  if (!candidates.length) { sdk.console.log("IDOR: no numeric id in path/query."); return; }

  // baseline
  let base; try { base = await sdk.requests.send(request.toSpec()); } catch (e) { sdk.console.log("IDOR: baseline failed"); return; }
  const baseLen = bodyStr(base.response.getBody()).length;

  const buildWith = (c, newVal) => {
    const spec = request.toSpec();
    if (c.where === "query") {
      const parts = query.split("&").filter(Boolean).map((p) => (p.split("=")[0] === c.name ? c.name + "=" + newVal : p));
      try { spec.setQuery(parts.join("&")); } catch (e) {}
    } else {
      const newPath = path.slice(0, c.idx) + path.slice(c.idx).replace(c.val, newVal);
      try { spec.setPath(newPath + (query ? "?" + query : "")); } catch (e) {}
    }
    return spec;
  };

  let hit = false;
  for (const c of candidates) {
    for (const delta of [-1, 1]) {
      const nv = String(parseInt(c.val, 10) + delta);
      const spec = buildWith(c, nv);
      let res; try { res = await sdk.requests.send(spec); } catch (e) { continue; }
      const code = res.response.getCode();
      const len = bodyStr(res.response.getBody()).length;
      if (code === 200 && len > 0 && Math.abs(len - baseLen) < Math.max(80, baseLen * 0.5)) {
        hit = true;
        sdk.console.log(`[IDOR] ${c.where} id ${c.val}->${nv} returned 200 len ${len} (base ${baseLen})`);
        await sdk.findings.create({ title: `Possible IDOR/BOLA — id ${c.val}->${nv}`, description: `Changing the ${c.where} identifier from ${c.val} to ${nv} on ${request.getPath()} (${request.getHost()}) still returned 200 with a comparable body (len ${len} vs ${baseLen}). You may be accessing another user's object. VERIFY the data belongs to a different user, then report. Fix: enforce per-object authorization server-side. See the IDOR explainer.`, reporter: "Active: IDOR Prober", request: res.request });
        break;
      }
    }
    if (hit) break;
  }
  if (!hit) sdk.console.log("IDOR: neighbouring ids did not return comparable 200 responses.");
}

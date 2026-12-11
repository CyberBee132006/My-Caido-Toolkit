/**
 * ============================================================================
 *  PASSIVE WORKFLOW — WebSocket Usage Detector
 * ============================================================================
 *  WHAT IT DOES
 *    Flags WebSocket upgrades (Upgrade: websocket / 101 Switching Protocols) and
 *    ws:// or wss:// endpoints referenced in page bodies, so you can test them
 *    for Cross-Site WebSocket Hijacking (CSWSH), missing Origin checks, and
 *    message injection. Covers OWASP WebSocket Security.
 *
 *  HOW TO RUN  (PASSIVE)
 * ============================================================================
 */
export async function run({ request, response }, sdk) {
  if (!request || !response) return;
  const headerVal = (o, n) => { const h = (o.getHeaders && o.getHeaders()) || {}; const l = n.toLowerCase(); for (const k in h) if (k.toLowerCase() === l) return (h[k] || []).join(", "); return ""; };
  const bodyStr = (o) => { try { const b = o.getBody && o.getBody(); if (!b) return ""; if (b.toText) return b.toText(); if (b.toRaw) return sdk.asString(b.toRaw()); return sdk.asString(b); } catch (e) { return ""; } };
  const isUpgrade = (headerVal(response, "upgrade") || "").toLowerCase().includes("websocket") || response.getCode() === 101 || (headerVal(request, "upgrade") || "").toLowerCase().includes("websocket");
  let refs = new Set();
  const body = bodyStr(response);
  let m; const re = /\b(wss?:\/\/[^\s"'<>]+)/gi;
  while ((m = re.exec(body)) !== null && refs.size < 8) refs.add(m[1]);
  if (!isUpgrade && !refs.size) return;
  const detail = isUpgrade ? "WebSocket handshake (Upgrade: websocket)" : `WebSocket endpoint(s) referenced: ${[...refs].join(", ")}`;
  sdk.console.log(`[WebSocket] ${request.getPath()}: ${detail}`);
  await sdk.findings.create({ title: "WebSocket usage — test for CSWSH", description: `${request.getPath()} (${request.getHost()}) involves ${detail}.\n\nTest: Cross-Site WebSocket Hijacking (does the handshake rely only on cookies with no Origin check / CSRF token?), message injection / XSS via WS data, and authorization on each message. Fix: validate Origin, use per-session tokens, authorize every message. See the WebSocket-Security explainer.`, reporter: "Passive: WebSocket Usage", request: request });
}

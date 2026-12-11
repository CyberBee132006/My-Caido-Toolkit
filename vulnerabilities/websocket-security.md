# WebSocket Security (incl. CSWSH)

> Weaknesses in WebSocket endpoints — above all Cross-Site WebSocket Hijacking — plus injection and missing per-message authorization.

## What it is
WebSockets (`ws://`/`wss://`) are long-lived, full-duplex channels opened via an HTTP upgrade handshake. They inherit the handshake's authentication (cookies) but are **not** protected by SameSite or CORS the way normal requests are — so they have their own CSRF-like problem.

## How it works (common flaws)
- **CSWSH**: if the handshake authenticates with cookies alone and the server doesn't check `Origin`, an attacker page can open a socket as the victim and read/drive it.
- **Message injection / XSS**: data from the socket rendered unsafely → DOM XSS.
- **Missing per-message authZ**: the socket is authenticated once, then any message is trusted (IDOR/privilege escalation over WS).
- **Tunneled SSRF/injection** inside WS frames.

## How an attacker thinks
"Does the WS handshake rely only on cookies? Is `Origin` checked or a CSRF token required? If not, I open the socket from my page and exfiltrate messages. What commands does it accept — can I ask for other users' data?" They review the JS for the WS URL and message schema.

## How to prove it (every variant)
- CSWSH PoC: from a foreign origin, open the socket (cookies auto-sent) and see if it connects and streams data.
- Tamper `Origin` in the handshake; drop any CSRF token.
- Fuzz messages for injection, IDOR (other ids), and unauthorized actions.

## How to fix it (blue team)
Validate the `Origin` header on the handshake; require a CSRF/session token in the handshake or first message. Authorize **every** message, not just the handshake. Encode data rendered from the socket. Use `wss://`.

## Test it in this toolkit
Passive: **WebSocket Usage Detector** (`websocket-usage-detector.js`) flags endpoints to test manually in Caido's WebSocket history.

## References
- OWASP: [WebSocket Security](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)
- PortSwigger: [WebSocket security](https://portswigger.net/web-security/websockets)

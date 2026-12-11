# HTTP Request Smuggling (Desync)

> **Summary:** A front-end proxy and a back-end server disagree about where one request ends and the next begins, so an attacker "smuggles" a hidden request that poisons other users' traffic. **CWE-444**.

## What it is
When a front-end (CDN/load balancer) and back-end parse `Content-Length` vs `Transfer-Encoding` differently, part of the attacker's body is treated by the back-end as the **start of the next request** — which may belong to another user.

## How it works (the mechanics)
- **CL.TE** — front-end honours `Content-Length`, back-end honours `Transfer-Encoding: chunked`. The chunk terminates early for the front-end; the leftover bytes prefix the next request for the back-end.
- **TE.CL** — the reverse.
- **TE obfuscation** — malformed `Transfer-Encoding` headers that one hop ignores and the other accepts.
- **H2.CL / H2.TE** — HTTP/2 → HTTP/1.1 downgrade desyncs.

## How an attacker thinks
"Can I make the back-end start reading mid-stream? If so I can prepend a victim's request with my own headers — steal their session, redirect them, or hit an internal endpoint."

## How to find & prove it
- Use raw-mode repeater; **do not URL-decode** the request. Templates are in [request-smuggling payloads](../payloads/request-smuggling/payloads.txt).
- **Timing confirmation**: a CL.TE desync leaves the socket waiting → the response hangs for ~the server timeout. A clean request returns instantly.
- Then confirm with a benign smuggled prefix (e.g. force the next response to 404) rather than attacking real users.
- Tool: Burp **HTTP Request Smuggler** (James Kettle) automates detection.

## Impact & escalation
Hijack other users' requests/sessions, bypass front-end security controls, cache poisoning, credential capture, and request routing to internal apps.

## How to fix it (blue team)
- Make front-end and back-end use the **same HTTP parser/version**; prefer HTTP/2 end-to-end and don't downgrade.
- Reject requests with both `Content-Length` and `Transfer-Encoding`, or with malformed `TE`.
- Disable connection reuse between front-end and back-end if parsers can't be aligned.

## References
- PortSwigger "HTTP request smuggling" (research + labs) · James Kettle's whitepapers.

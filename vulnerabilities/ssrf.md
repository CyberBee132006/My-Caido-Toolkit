# Server-Side Request Forgery (SSRF)

> **Summary:** You make the *server* send HTTP(S)/other requests to a destination you choose —
> reaching internal services and cloud metadata the attacker can't hit directly. **OWASP:** A10 ·
> **CWE-918**.

## What it is
Any feature where the server fetches a URL you supply (webhooks, "import from URL", link
previews, PDF/image generators, SSO/OIDC, file importers) can be abused to make the server
request *internal* resources: `127.0.0.1`, internal admin panels, databases, and — the crown
jewel — cloud metadata endpoints that hand out credentials.

## How it works (the mechanics)
The server does `fetch(userURL)`. Instead of `https://example.com/image.png`, you give it
`http://169.254.169.254/latest/meta-data/iam/security-credentials/`. The server, sitting inside
the cloud network, retrieves the IAM credentials and returns (or acts on) them.

- **Full-response SSRF:** the fetched content comes back to you.
- **Blind SSRF:** no response body, but you confirm via an out-of-band (OOB) callback to your
  server, or via timing.

## How an attacker thinks
1. "Does any parameter make the server fetch a URL?" (url, webhook, image, feed, callback,
   import, proxy, redirect_uri...)
2. "Can I point it at `127.0.0.1` / internal hosts / cloud metadata?"
3. "Is there a filter? Bypass it" — alternate IP encodings, DNS rebinding, redirects,
   `user@host`, `host#`, protocol smuggling (`gopher://`, `file://`, `dict://`).
4. "What's internal?" Scan ports via SSRF; reach Redis/Elasticsearch/admin UIs with no auth.
5. "Can I get credentials?" AWS IMDS, GCP/Azure metadata → cloud account access.

## How to find & prove it (every variant)
- **Passive:** the *Open Redirect Sniffer* and reflected-input checks surface URL-taking params;
  review anything that fetches.
- **Active:** the *SSRF Prober* workflow injects metadata/internal URLs and checks for
  signatures; set its `OOB` to your interactsh host for blind detection.
- **Payloads:** `payloads/ssrf/targets.txt` (metadata, internal, IP-encoding and parser bypasses,
  protocol smuggling).
- **Prove it:**
  - *Full-response:* show the internal/metadata content in the response.
  - *Blind:* show the DNS/HTTP callback hitting your OOB server (interactsh).
  - *Impact:* retrieve AWS IAM creds from
    `http://169.254.169.254/latest/meta-data/iam/security-credentials/ROLE` and note you could
    use them (don't actually use third-party creds without authorization).
- **Filter bypasses to try when `127.0.0.1` is blocked:** `2130706433` (decimal), `0x7f000001`
  (hex), `127.1`, `localtest.me`, redirect from a host you control, DNS rebinding.

## Impact & escalation
Cloud credential theft → cloud account takeover; access to internal admin panels and databases;
internal port scanning; reading cloud config; and RCE via smuggled protocols (e.g. gopher→Redis).

## How to fix it (blue team)
1. **Allow-list** the exact outbound hosts/schemes the feature needs; deny everything else.
2. **Block internal ranges** (127.0.0.0/8, 169.254.0.0/16, 10/8, 172.16/12, 192.168/16, `::1`)
   *after* DNS resolution, and re-check after every redirect (resolve-then-validate-then-fetch,
   using the validated IP).
3. **Disable unused URL schemes** (no `file://`, `gopher://`, `dict://`).
4. **Require IMDSv2** on AWS (session-token metadata) and restrict the metadata endpoint.
5. **Network segmentation / egress firewall** so the app server can't reach sensitive internals.

## References
- OWASP SSRF: https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/
- PortSwigger SSRF labs: https://portswigger.net/web-security/ssrf
- SSRF bible / HackTricks SSRF: https://book.hacktricks.xyz/pentesting-web/ssrf-server-side-request-forgery

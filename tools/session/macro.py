#!/usr/bin/env python3
# =============================================================================
#  macro.py — session-handling macro runner (Burp "macros + session rules")
# -----------------------------------------------------------------------------
#  Burp's session-handling rules keep you logged in while you fuzz: they run a
#  macro (e.g. log in again) and inject the fresh token into every request.
#  This is the free, scriptable version:
#
#     1. LOGIN   — send a login request, get a response
#     2. EXTRACT — pull a token from the response (regex / JSON path / cookie)
#     3. INJECT  — print the token so you can feed it to intruder.py / Caido
#                  Match & Replace, or (with --test) replay a protected request
#                  to confirm the session is live.
#
#  Define the flow in a small JSON file (see session.example.json). This keeps
#  secrets OUT of the code and lets you re-run re-auth whenever the token dies.
#
#  USAGE
#    python3 macro.py -c session.json                 # login + print token
#    python3 macro.py -c session.json --test          # also hit a guarded URL
#    python3 macro.py -c session.json --proxy 127.0.0.1:8080   # through Caido
#
#  CAIDO TIE-IN: take the printed token and drop it into a Match & Replace rule
#  (replace the stale Authorization/Cookie header) so your whole session stays
#  authenticated automatically while you test.
#
#  ⚠️  AUTHORIZED TARGETS ONLY. Use real credentials only on apps you own or are
#  authorised to test. Keep session.json out of git (it holds credentials).
# =============================================================================
import argparse, json, re, sys, urllib.request, urllib.error, http.cookiejar


def extract(resp_body, resp_headers, spec):
    """Pull a value out of the login response per the config's 'extract' block."""
    kind = spec.get("from", "regex")
    if kind == "regex":
        m = re.search(spec["pattern"], resp_body)
        if not m:
            return None
        return m.group(1) if m.groups() else m.group(0)
    if kind == "json":
        try:
            data = json.loads(resp_body)
        except Exception:
            return None
        cur = data
        for key in spec["path"].split("."):
            if isinstance(cur, dict) and key in cur:
                cur = cur[key]
            else:
                return None
        return str(cur)
    if kind == "cookie":
        # resp_headers is a list of (name, value); find Set-Cookie: name=...
        want = spec["name"]
        for k, v in resp_headers:
            if k.lower() == "set-cookie" and v.startswith(want + "="):
                return v.split(";", 1)[0].split("=", 1)[1]
    if kind == "header":
        want = spec["name"].lower()
        for k, v in resp_headers:
            if k.lower() == want:
                return v
    return None


def do_request(step, proxy, token=None):
    """Perform one configured HTTP step and return (status, body, headers)."""
    url = step["url"]
    method = step.get("method", "GET").upper()
    headers = dict(step.get("headers", {}))
    # allow {{token}} substitution anywhere in headers/body once we have one
    def sub(s):
        return s.replace("{{token}}", token or "") if isinstance(s, str) else s
    headers = {k: sub(v) for k, v in headers.items()}
    body = step.get("body")
    if body is not None:
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
            headers.setdefault("Content-Type", "application/json")
        body = sub(body).encode()

    handlers = [urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())]
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)

    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with opener.open(req, timeout=20) as r:
            return r.status, r.read().decode("utf-8", "replace"), list(r.headers.items())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), list(e.headers.items())


def main():
    ap = argparse.ArgumentParser(description="session-handling macro runner")
    ap.add_argument("-c", "--config", required=True, help="session JSON config")
    ap.add_argument("--test", action="store_true", help="also hit the protected URL")
    ap.add_argument("--proxy", help="route through a proxy, e.g. 127.0.0.1:8080")
    args = ap.parse_args()

    with open(args.config, encoding="utf-8") as f:
        cfg = json.load(f)
    proxy = None
    if args.proxy:
        proxy = ("http://" + args.proxy) if "://" not in args.proxy else args.proxy

    print("[macro] step 1: login …")
    status, body, headers = do_request(cfg["login"], proxy)
    print(f"[macro]   login responded HTTP {status}")

    token = extract(body, headers, cfg["extract"])
    if not token:
        print("[macro] ✗ could not extract a token — check your 'extract' config "
              "against the real login response.")
        sys.exit(2)
    # mask the middle so the token isn't splashed in full across logs
    masked = token[:6] + "…" + token[-4:] if len(token) > 12 else "…"
    print(f"[macro] ✓ extracted token ({len(token)} chars): {masked}")
    print(f"[macro]   full token:\n{token}")

    if args.test and cfg.get("protected"):
        print("[macro] step 2: replay a protected request with the fresh token …")
        s2, b2, _ = do_request(cfg["protected"], proxy, token=token)
        ok = cfg.get("success_contains")
        verdict = ("SESSION LIVE" if (ok and ok in b2) or (not ok and s2 < 400)
                   else "NOT authenticated")
        print(f"[macro]   protected responded HTTP {s2} → {verdict}")

    print("\n[macro] CAIDO: paste the token into a Match & Replace rule that "
          "rewrites the stale Authorization/Cookie header, so your whole "
          "session stays authenticated while you test.")


if __name__ == "__main__":
    main()

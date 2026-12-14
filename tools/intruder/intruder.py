#!/usr/bin/env python3
# =============================================================================
#  intruder.py — Burp-Intruder-style request fuzzer (free, offline, scriptable)
# -----------------------------------------------------------------------------
#  Replays ONE base request many times, substituting payloads into the marked
#  positions, exactly like Burp Intruder. Supports the four classic attack
#  types, payload processing (encoders), and grep-match / grep-extract so you
#  can tell hits from misses at a glance.
#
#  MARK POSITIONS with §...§ in the request file (like Burp's § markers). The
#  text between a pair of § is a position; whatever is inside is the default.
#     GET /user?id=§1§ HTTP/1.1
#     Host: §target.com§
#
#  ATTACK TYPES (-a):
#    sniper        one position at a time, each payload from set 1   (default)
#    battering     same payload from set 1 into ALL positions at once
#    pitchfork     set i → position i, iterate sets in lockstep (1:1:1)
#    clusterbomb   every combination of every set (nested loops)
#
#  USAGE
#    python3 intruder.py -r req.txt -w payloads.txt
#    python3 intruder.py -r req.txt -a clusterbomb -w users.txt -w passwords.txt \
#                        --proxy 127.0.0.1:8080 --match "Welcome" --https
#
#  OPTIONS
#    -r FILE          base request file with §markers§ (required)
#    -w FILE          payload set (repeat for multiple sets); or -p "a,b,c"
#    -p LIST          inline comma-separated payload set (repeat like -w)
#    -a TYPE          attack type (see above); default sniper
#    --https          send over TLS (default: infer from :443 / https)
#    --host HOST      override Host / target host
#    --port N         override port
#    --proxy h:p      send through a proxy (route into Caido: 127.0.0.1:8080)
#    --enc CHAIN      payload processing, comma chain: url,urldouble,b64,html,upper,lower
#    --match STR      grep-match: flag responses containing STR
#    --extract REGEX  grep-extract: pull first regex group from each response
#    --delay SEC      delay between requests (be polite / dodge rate-limits)
#    --timeout SEC    per-request timeout (default 15)
#
#  ⚠️  AUTHORIZED TARGETS ONLY. This sends real traffic. Only use it on assets
#  you own or that are in a written bug-bounty / pentest scope.
# =============================================================================
import argparse, itertools, re, socket, ssl, sys, time, base64, urllib.parse

MARK = "§"  # the § character


def parse_args():
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("-r", "--request", required=True)
    ap.add_argument("-w", "--wordlist", action="append", default=[])
    ap.add_argument("-p", "--payloads", action="append", default=[])
    ap.add_argument("-a", "--attack", default="sniper",
                    choices=["sniper", "battering", "pitchfork", "clusterbomb"])
    ap.add_argument("--https", action="store_true")
    ap.add_argument("--host")
    ap.add_argument("--port", type=int)
    ap.add_argument("--proxy")
    ap.add_argument("--enc", default="")
    ap.add_argument("--match")
    ap.add_argument("--extract")
    ap.add_argument("--delay", type=float, default=0.0)
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("-h", "--help", action="store_true")
    return ap.parse_args()


# ---- payload processing (same spirit as the payload-engine encoders) --------
ENCODERS = {
    "url": lambda s: urllib.parse.quote(s, safe=""),
    "urldouble": lambda s: urllib.parse.quote(urllib.parse.quote(s, safe=""), safe=""),
    "b64": lambda s: base64.b64encode(s.encode()).decode(),
    "html": lambda s: "".join({"&": "&amp;", "<": "&lt;", ">": "&gt;",
                                '"': "&quot;", "'": "&#39;"}.get(c, c) for c in s),
    "upper": str.upper,
    "lower": str.lower,
}


def process(payload, chain):
    for step in [c for c in chain.split(",") if c]:
        fn = ENCODERS.get(step.strip())
        if fn:
            payload = fn(payload)
    return payload


# ---- load the base request and find its § positions -------------------------
def load_request(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        raw = f.read()
    # split on § pairs: odd indices are the marked positions
    parts = raw.split(MARK)
    if len(parts) % 2 == 0:
        sys.exit("error: unbalanced § markers in the request file")
    positions = parts[1::2]           # the defaults inside the markers
    return parts, len(positions), positions


def build_request(parts, values):
    """Rebuild the raw request, dropping `values` into the § positions.

    After splitting on §, even indices are literal text and odd indices are
    the marked positions (holding their defaults). We keep the literals and
    swap each position for the next injected value.
    """
    out, vi = [], 0
    for i, chunk in enumerate(parts):
        if i % 2 == 0:
            out.append(chunk)                     # literal text between markers
        else:
            if vi < len(values):
                out.append(values[vi]); vi += 1   # injected payload
            else:
                out.append(chunk)                 # fall back to the default
    return "".join(out)


# ---- target detection from the request line + Host header -------------------
def detect_target(raw, args):
    host = args.host
    port = args.port
    https = args.https
    m = re.search(r"^Host:\s*([^\r\n:]+)(?::(\d+))?", raw, re.I | re.M)
    if m and not host:
        host = m.group(1).strip()
        if m.group(2) and not port:
            port = int(m.group(2))
    # absolute URL in the request line?
    m2 = re.match(r"^\S+\s+https?://([^/:\s]+)(?::(\d+))?", raw, re.I)
    if m2 and not host:
        host = m2.group(1)
        if m2.group(2) and not port:
            port = int(m2.group(2))
        https = raw.lower().startswith(("get https://", "post https://")) or https
    if not port:
        port = 443 if https else 80
    if port == 443:
        https = True
    if not host:
        sys.exit("error: could not find target host; pass --host")
    return host, port, https


# ---- one raw HTTP send (optionally via proxy, optionally TLS) ---------------
def send(raw, host, port, https, proxy, timeout):
    data = raw if raw.endswith("\r\n\r\n") or "\r\n\r\n" in raw else raw + "\r\n\r\n"
    data = data.replace("\n", "\r\n").replace("\r\r\n", "\r\n")
    if proxy:
        ph, pp = proxy.split(":")
        sock = socket.create_connection((ph, int(pp)), timeout=timeout)
        # For TLS targets through an HTTP proxy, CONNECT-tunnel first.
        if https:
            sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
            sock.recv(4096)
            sock = ssl.create_default_context().wrap_socket(
                sock, server_hostname=host) if False else _wrap_insecure(sock, host)
    else:
        sock = socket.create_connection((host, port), timeout=timeout)
        if https:
            sock = _wrap_insecure(sock, host)
    try:
        sock.sendall(data.encode("utf-8", "replace"))
        chunks, sock_timeout = [], time.time() + timeout
        sock.settimeout(timeout)
        while time.time() < sock_timeout:
            try:
                b = sock.recv(65536)
            except socket.timeout:
                break
            if not b:
                break
            chunks.append(b)
            if len(b) < 65536 and len(chunks) > 0:
                # likely done for small responses
                if b"\r\n\r\n" in b"".join(chunks):
                    pass
        return b"".join(chunks).decode("utf-8", "replace")
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _wrap_insecure(sock, host):
    # pentest recon talks to hosts with broken/self-signed certs; we are not
    # protecting secrets here, so verification is intentionally relaxed.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(sock, server_hostname=host)


# ---- build the payload tuples for each attack type --------------------------
def load_sets(args):
    sets = []
    for w in args.wordlist:
        with open(w, encoding="utf-8", errors="replace") as f:
            sets.append([ln.rstrip("\n") for ln in f if ln.strip()])
    for p in args.payloads:
        sets.append([x for x in p.split(",")])
    if not sets:
        sys.exit("error: give at least one payload set with -w or -p")
    return sets


def iter_cases(attack, npos, sets, defaults):
    """Yield (label, [value-per-position]) tuples for the chosen attack.

    `defaults` are the original §...§ values; untargeted positions keep them,
    matching Burp (sniper leaves other positions at their base value).
    """
    base = list(defaults) + [""] * (npos - len(defaults))
    if attack == "sniper":
        for pos in range(npos):
            for pl in sets[0]:
                values = list(base)
                values[pos] = pl
                yield (f"pos{pos+1}={pl}", values)
    elif attack == "battering":
        for pl in sets[0]:
            yield (f"all={pl}", [pl] * npos)
    elif attack == "pitchfork":
        for combo in zip(*sets[:npos]):
            values = list(base)
            for i, v in enumerate(combo):
                values[i] = v
            yield ("|".join(combo), values)
    elif attack == "clusterbomb":
        for combo in itertools.product(*sets[:npos]):
            values = list(base)
            for i, v in enumerate(combo):
                values[i] = v
            yield ("|".join(combo), values)


# ---- response summary -------------------------------------------------------
def summarize(resp):
    status = resp.split("\r\n", 1)[0] if resp else "(no response)"
    code = "---"
    m = re.match(r"HTTP/\S+\s+(\d+)", status)
    if m:
        code = m.group(1)
    return code, len(resp)


def main():
    args = parse_args()
    if args.help:
        print(__doc__ if __doc__ else "see header comment"); sys.exit(0)
    parts, npos, defaults = load_request(args.request)
    if npos == 0:
        sys.exit("error: no § positions found. Wrap targets like §payload§.")
    sets = load_sets(args)
    with open(args.request, encoding="utf-8", errors="replace") as f:
        raw0 = f.read().replace(MARK, "")
    host, port, https = detect_target(raw0, args)
    rx = re.compile(args.extract) if args.extract else None

    print(f"[intruder] {args.attack}  positions={npos}  sets={len(sets)}  "
          f"target={host}:{port} {'(TLS)' if https else ''}"
          f"{'  via ' + args.proxy if args.proxy else ''}")
    print(f"{'#':>4}  {'code':>4}  {'bytes':>7}  {'match':>5}  label / extract")
    print("-" * 72)

    n = 0
    for label, values in iter_cases(args.attack, npos, sets, defaults):
        values = [process(v, args.enc) for v in values]
        req = build_request(parts, values)
        try:
            resp = send(req, host, port, https, args.proxy, args.timeout)
        except Exception as e:
            print(f"{n:>4}  ERR   {'':>7}  {'':>5}  {label}  ({e})")
            n += 1
            continue
        code, size = summarize(resp)
        hit = ""
        if args.match and args.match in resp:
            hit = "YES"
        extra = label
        if rx:
            m = rx.search(resp)
            if m:
                extra += f"   →  {m.group(1) if m.groups() else m.group(0)}"
        flag = "  <<<" if hit else ""
        print(f"{n:>4}  {code:>4}  {size:>7}  {hit:>5}  {extra}{flag}")
        n += 1
        if args.delay:
            time.sleep(args.delay)
    print("-" * 72)
    print(f"[intruder] done — {n} requests sent. 'match' column flags your --match hits.")


if __name__ == "__main__":
    main()

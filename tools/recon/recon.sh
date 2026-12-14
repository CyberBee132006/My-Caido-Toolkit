#!/usr/bin/env bash
# =============================================================================
#  recon.sh — automated recon pipeline that feeds straight into Caido
# -----------------------------------------------------------------------------
#  PHILOSOPHY  (the "best free setup": recon finds the weak spots, the proxy
#  tests them). This does the RECON half automatically, then hands the whole
#  attack surface to Caido so you do the TESTING half in one place.
#
#  THE 10-TOOL FLOW  (mirrors the popular free setup; Burp → Caido for us):
#     1. subfinder (+assetfinder) → subdomains
#     2. httpx                    → which are live  (title/tech/status)
#     3. gowitness                → screenshot every live host
#     4. waymore (+gau/wayback)   → archived / "deleted" pages
#     5. katana                   → crawl every link      (proxy into Caido)
#     6. jsluice                  → keys & endpoints hiding in JavaScript
#     7. ffuf                     → brute hidden pages     (--fuzz)
#     8. nuclei                   → known bugs / CVEs      (--nuclei)
#     9. gf                       → bucket params by bug class (xss/sqli/…)
#    10. CAIDO handoff            → scope + proxied crawl + triage pointer
#    (naabu port scan available with --ports)
#
#  USAGE
#     ./recon.sh <domain> [options]
#     ./recon.sh example.com --caido --nuclei
#     ./recon.sh example.com --caido --fuzz --wordlist ~/wordlists/common.txt
#
#  OPTIONS
#     --caido            route the crawl + scans through Caido's proxy
#     --proxy host:port  Caido proxy address (default 127.0.0.1:8080)
#     --nuclei           run a nuclei sweep on live hosts (sends traffic!)
#     --fuzz             run ffuf content discovery      (sends lots of traffic!)
#     --wordlist <path>  wordlist for ffuf (else tries common SecLists paths)
#     --ports            run a naabu port scan (sends traffic!)
#     --out <dir>        output directory (default: recon-<domain>-<date>)
#     -h | --help        this help
#
#  ⚠️  AUTHORIZED TARGETS ONLY. Most phases send traffic. Only run against
#  assets you own or that are in a written bug-bounty / pentest scope.
# =============================================================================
set -uo pipefail

# ---- args -------------------------------------------------------------------
DOMAIN=""; PROXY="127.0.0.1:8080"; USE_CAIDO=0; RUN_NUCLEI=0; RUN_PORTS=0; RUN_FUZZ=0; OUT=""; WORDLIST=""
while [ $# -gt 0 ]; do
  case "$1" in
    --caido)   USE_CAIDO=1 ;;
    --proxy)   PROXY="$2"; shift ;;
    --nuclei)  RUN_NUCLEI=1 ;;
    --fuzz)    RUN_FUZZ=1 ;;
    --wordlist) WORDLIST="$2"; shift ;;
    --ports)   RUN_PORTS=1 ;;
    --out)     OUT="$2"; shift ;;
    -h|--help) sed -n '2,45p' "$0"; exit 0 ;;
    -*)        echo "unknown option: $1"; exit 1 ;;
    *)         DOMAIN="$1" ;;
  esac
  shift
done
[ -z "$DOMAIN" ] && { echo "usage: $0 <domain> [--caido --nuclei --fuzz --ports]"; exit 1; }
[ -z "$OUT" ] && OUT="recon-${DOMAIN}-$(date +%Y%m%d)"

c_b(){ printf "\n\033[1;36m▸ %s\033[0m\n" "$*"; }
c_g(){ printf "\033[32m  %s\033[0m\n" "$*"; }
c_y(){ printf "\033[33m  %s\033[0m\n" "$*"; }
have(){ command -v "$1" >/dev/null 2>&1; }
n(){ [ -f "$1" ] && wc -l < "$1" | tr -d ' ' || echo 0; }
# curl flags: route through Caido when --caido so even fetches are logged there
CURL=(curl -s -k --max-time 20); [ $USE_CAIDO -eq 1 ] && CURL+=(-x "http://$PROXY")

mkdir -p "$OUT"/{gf,caido,screenshots,js}
echo "Target: $DOMAIN    Output: $OUT/"
printf "\033[31m  AUTHORIZED TESTING ONLY — traffic-sending phases are gated.\033[0m\n"

# ---- 1. SUBDOMAIN ENUMERATION (passive) -------------------------------------
c_b "1  Subdomains (subfinder + assetfinder)"
: > "$OUT/all.subs"
have subfinder   && subfinder -silent -d "$DOMAIN" 2>/dev/null    | anew -q "$OUT/all.subs"
have assetfinder && assetfinder --subs-only "$DOMAIN" 2>/dev/null | anew -q "$OUT/all.subs"
echo "$DOMAIN" | anew -q "$OUT/all.subs"
c_g "$(n "$OUT/all.subs") subdomains → all.subs"

# ---- 1b. RESOLVE ------------------------------------------------------------
if have dnsx; then dnsx -silent -l "$OUT/all.subs" 2>/dev/null | anew -q "$OUT/resolved.subs"
else cp "$OUT/all.subs" "$OUT/resolved.subs"; fi

# ---- 2. LIVE WEB HOSTS (httpx) ----------------------------------------------
c_b "2  Live hosts (httpx)   [sends traffic]"
if have httpx; then
  httpx -silent -l "$OUT/resolved.subs" -title -tech-detect -status-code -json -o "$OUT/live.json" 2>/dev/null
  if have jq; then jq -r '.url' "$OUT/live.json" 2>/dev/null | anew -q "$OUT/live.txt"
  else grep -oE 'https?://[^"]+' "$OUT/live.json" | sort -u > "$OUT/live.txt"; fi
else
  sed 's#^#https://#' "$OUT/resolved.subs" > "$OUT/live.txt"; c_y "httpx missing — assuming https://"
fi
c_g "$(n "$OUT/live.txt") live hosts → live.txt  (details: live.json)"

# ---- 3. SCREENSHOTS (gowitness) ---------------------------------------------
c_b "3  Screenshots (gowitness)   [sends traffic]"
if have gowitness; then
  # gowitness CLI changed between v2 and v3 — try v3 then fall back to v2.
  gowitness scan file -f "$OUT/live.txt" --screenshot-path "$OUT/screenshots" 2>/dev/null \
    || gowitness file -f "$OUT/live.txt" -P "$OUT/screenshots" 2>/dev/null \
    || c_y "gowitness ran with a different CLI — check its --help for your version"
  c_g "screenshots → screenshots/  (open them to spot logins, panels, odd apps fast)"
  # Build a browsable gallery + a manifest the Caido plugin can load.
  SDIR="$(cd "$(dirname "$0")" && pwd)"
  if command -v python3 >/dev/null 2>&1 && ls "$OUT/screenshots"/*.png >/dev/null 2>&1; then
    python3 "$SDIR/gallery.py" "$OUT/screenshots" >/dev/null 2>&1 \
      && c_g "gallery → screenshots/screenshots-gallery.html (open it) + screenshots-manifest.json (for Caido plugin)"
  fi
else
  c_y "gowitness missing — skip (run install.sh)"
fi

# ---- (opt) PORT SCAN --------------------------------------------------------
if [ $RUN_PORTS -eq 1 ] && have naabu; then
  c_b "   Ports (naabu, top 1000)   [sends traffic]"
  naabu -silent -l "$OUT/resolved.subs" -top-ports 1000 -o "$OUT/ports.txt" 2>/dev/null
  c_g "$(n "$OUT/ports.txt") open host:port → ports.txt"
fi

# ---- 4. ARCHIVED / "DELETED" PAGES (waymore + gau + waybackurls) ------------
c_b "4  Archived/deleted pages (waymore + gau + waybackurls)"
have waymore     && waymore -i "$DOMAIN" -mode U -oU "$OUT/waymore.txt" >/dev/null 2>&1 && cat "$OUT/waymore.txt" 2>/dev/null | anew -q "$OUT/all.urls"
have gau         && gau --subs "$DOMAIN" 2>/dev/null         | anew -q "$OUT/all.urls"
have waybackurls && echo "$DOMAIN" | waybackurls 2>/dev/null | anew -q "$OUT/all.urls"
c_g "$(n "$OUT/all.urls") archived URLs so far → all.urls"

# ---- 5. CRAWL EVERY LINK (katana) — proxy into Caido ------------------------
c_b "5  Crawl (katana)   [sends traffic]"
KPROXY=(); [ $USE_CAIDO -eq 1 ] && { KPROXY=(-proxy "http://$PROXY"); c_y "crawl routed THROUGH Caido at $PROXY"; }
have katana && katana -silent -list "$OUT/live.txt" -jc -d 2 -kf all "${KPROXY[@]}" 2>/dev/null | anew -q "$OUT/all.urls"
c_g "$(n "$OUT/all.urls") total URLs → all.urls"
# split out JavaScript files for the next phase
grep -iE '\.js($|\?)' "$OUT/all.urls" 2>/dev/null | sort -u > "$OUT/js/js-urls.txt"
c_g "$(n "$OUT/js/js-urls.txt") JavaScript files → js/js-urls.txt"

# ---- 6. KEYS & ENDPOINTS IN JAVASCRIPT (jsluice) ----------------------------
c_b "6  Secrets & endpoints in JS (jsluice)   [fetches JS]"
if have jsluice && [ -s "$OUT/js/js-urls.txt" ]; then
  : > "$OUT/js/endpoints.txt"; : > "$OUT/js/secrets.txt"
  # bound the work to the first 200 JS files to keep runs sane
  head -200 "$OUT/js/js-urls.txt" | while read -r u; do
    body="$("${CURL[@]}" "$u")" || continue
    printf '%s' "$body" | jsluice urls -R "$u" 2>/dev/null >> "$OUT/js/endpoints.txt"
    printf '%s' "$body" | jsluice secrets  2>/dev/null >> "$OUT/js/secrets.txt"
  done
  c_g "$(n "$OUT/js/endpoints.txt") endpoints, $(n "$OUT/js/secrets.txt") secret candidates → js/"
else
  c_y "jsluice missing or no JS found — skip"
fi

# ---- 7. HIDDEN PAGES (ffuf content discovery) -------------------------------
if [ $RUN_FUZZ -eq 1 ]; then
  c_b "7  Hidden pages (ffuf)   [sends LOTS of traffic]"
  # pick a wordlist: --wordlist, else a common SecLists path, else skip
  WL="$WORDLIST"
  for cand in "$HOME/wordlists/common.txt" \
              "/usr/share/seclists/Discovery/Web-Content/common.txt" \
              "/opt/homebrew/share/seclists/Discovery/Web-Content/common.txt"; do
    [ -z "$WL" ] && [ -f "$cand" ] && WL="$cand"
  done
  if have ffuf && [ -n "$WL" ] && [ -f "$WL" ]; then
    FPROXY=(); [ $USE_CAIDO -eq 1 ] && FPROXY=(-x "http://$PROXY")
    : > "$OUT/ffuf.txt"
    head -40 "$OUT/live.txt" | while read -r host; do
      ffuf -u "${host%/}/FUZZ" -w "$WL" -mc 200,204,301,302,307,401,403 \
           -t 40 -s "${FPROXY[@]}" 2>/dev/null | sed "s#^#${host%/}/#" >> "$OUT/ffuf.txt"
    done
    c_g "$(n "$OUT/ffuf.txt") hidden paths → ffuf.txt"
  else
    c_y "ffuf missing or no wordlist — pass --wordlist <path> (install SecLists)"
  fi
else
  c_b "7  Hidden pages (ffuf) — skipped (add --fuzz --wordlist <path>)"
fi

# ---- 8. KNOWN BUGS (nuclei) -------------------------------------------------
if [ $RUN_NUCLEI -eq 1 ] && have nuclei; then
  c_b "8  Known bugs (nuclei)   [sends traffic]"
  NPROXY=(); [ $USE_CAIDO -eq 1 ] && NPROXY=(-proxy "http://$PROXY")
  nuclei -silent -l "$OUT/live.txt" -severity low,medium,high,critical "${NPROXY[@]}" -o "$OUT/nuclei.txt" 2>/dev/null
  c_g "$(n "$OUT/nuclei.txt") nuclei findings → nuclei.txt"
else
  c_b "8  Known bugs (nuclei) — skipped (add --nuclei)"
fi

# ---- 9. PARAMETER TRIAGE (gf) -----------------------------------------------
c_b "9  Parameter triage (gf patterns)"
if have gf && [ -d "$HOME/.gf" ]; then
  for pat in xss sqli ssrf lfi redirect ssti rce idor; do
    gf "$pat" < "$OUT/all.urls" 2>/dev/null | anew -q "$OUT/gf/$pat.txt" >/dev/null
    cnt=$(n "$OUT/gf/$pat.txt"); [ "$cnt" != "0" ] && c_g "$pat: $cnt URLs → gf/$pat.txt"
  done
else
  c_y "gf / ~/.gf missing — skip (run install.sh)"
fi

# ---- 10. CAIDO HANDOFF ------------------------------------------------------
c_b "10 Caido handoff"
awk -F/ '{print $3}' "$OUT/live.txt" | sed 's/:.*//' | sort -u \
  | sed 's/\./\\./g; s/^/^(.*\\.)?/; s/$/$/' > "$OUT/caido/scope-include.txt"
awk -F/ '{print $3}' "$OUT/live.txt" | sed 's/:.*//' | sort -u > "$OUT/caido/hosts.txt"
cp "$OUT/all.urls" "$OUT/caido/urls-seed.txt"
c_g "scope regex → caido/scope-include.txt  (paste into Caido → Scope → Include)"
c_g "hosts      → caido/hosts.txt      urls → caido/urls-seed.txt"
[ $USE_CAIDO -eq 1 ] && c_g "crawl/scan were proxied through Caido — check HTTP history now." \
                     || c_y "re-run with --caido to push the live crawl into Caido."

# ---- summary + AI/triage pointer (step 10: 'AI runs it for you') ------------
printf "\n\033[1;32m✓ Recon complete for %s\033[0m\n" "$DOMAIN"
cat <<SUM
  subs: $(n "$OUT/all.subs")   live: $(n "$OUT/live.txt")   urls: $(n "$OUT/all.urls")   JS: $(n "$OUT/js/js-urls.txt")
  xss: $(n "$OUT/gf/xss.txt")   sqli: $(n "$OUT/gf/sqli.txt")   secrets: $(n "$OUT/js/secrets.txt")
  output: $OUT/

  NEXT (the 'AI runs it for you' part — triage + report):
   • Paste caido/scope-include.txt into Caido, let the PASSIVE workflows run.
   • Right-click the gf/* URLs in Caido → run the ACTIVE probers.
   • Unsure about a response?   curl -s <url> | python3 tools/triage/triage.py
   • Generate payloads:          python3 tools/payload-engine/payloadgen.py <class> --context url
   • Blind bugs:                 ./tools/oob/listen.sh  +  tools/oob/oob.py
   • Confirmed a bug?            python3 tools/report/report.py -f finding.json > report.md
SUM

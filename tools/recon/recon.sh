#!/usr/bin/env bash
# =============================================================================
#  recon.sh — automated recon pipeline that feeds straight into Caido
# -----------------------------------------------------------------------------
#  PHILOSOPHY  (the "best free setup": recon finds the weak spots, the proxy
#  tests them). This script does the RECON half automatically, then hands the
#  whole attack surface to Caido so you do the TESTING half in one place.
#
#  THE PIPELINE  (each phase feeds the next):
#     1. SUBDOMAINS      subfinder + assetfinder        → all.subs
#     2. RESOLVE         dnsx                            → resolved.subs
#     3. LIVE HOSTS      httpx (title/tech/status)       → live.txt / live.json
#     4. PORTS           naabu (top ports)               → ports.txt        [--ports]
#     5. CRAWL + ARCHIVE katana + gau + waybackurls      → all.urls
#     6. PARAM TRIAGE    gf patterns                     → gf/<class>.txt
#     7. VULN SWEEP      nuclei                          → nuclei.txt       [--nuclei]
#     8. CAIDO HANDOFF   scope file + proxied crawl      → caido/           [--caido]
#
#  CAIDO HANDOFF is the important part. With --caido the crawl is sent THROUGH
#  Caido's proxy (default 127.0.0.1:8080), so every discovered URL lands in
#  Caido's HTTP history / sitemap, ready for your passive & active workflows.
#  It also writes a scope include-list (regex) you paste into Caido → Scope.
#
#  USAGE
#     ./recon.sh <domain> [options]
#     ./recon.sh example.com --caido --nuclei
#     ./recon.sh example.com --proxy 127.0.0.1:8081 --ports
#
#  OPTIONS
#     --caido            route the crawl through Caido's proxy + write scope
#     --proxy host:port  Caido proxy address (default 127.0.0.1:8080)
#     --nuclei           run a nuclei sweep on live hosts (sends traffic!)
#     --ports            run a naabu port scan (sends traffic!)
#     --out <dir>        output directory (default: recon-<domain>-<date>)
#     -h | --help        this help
#
#  ⚠️  AUTHORIZED TARGETS ONLY. Phases 3–8 send traffic to the target. Only run
#  this against assets you own or that are in a written bug-bounty / pentest
#  scope. Unauthorized scanning is illegal.
# =============================================================================
set -uo pipefail

# ---- args -------------------------------------------------------------------
DOMAIN=""; PROXY="127.0.0.1:8080"; USE_CAIDO=0; RUN_NUCLEI=0; RUN_PORTS=0; OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --caido)  USE_CAIDO=1 ;;
    --proxy)  PROXY="$2"; shift ;;
    --nuclei) RUN_NUCLEI=1 ;;
    --ports)  RUN_PORTS=1 ;;
    --out)    OUT="$2"; shift ;;
    -h|--help) sed -n '2,46p' "$0"; exit 0 ;;
    -*)       echo "unknown option: $1"; exit 1 ;;
    *)        DOMAIN="$1" ;;
  esac
  shift
done
[ -z "$DOMAIN" ] && { echo "usage: $0 <domain> [--caido --nuclei --ports]"; exit 1; }
[ -z "$OUT" ] && OUT="recon-${DOMAIN}-$(date +%Y%m%d)"

c_b(){ printf "\n\033[1;36m▸ %s\033[0m\n" "$*"; }
c_g(){ printf "\033[32m  %s\033[0m\n" "$*"; }
c_y(){ printf "\033[33m  %s\033[0m\n" "$*"; }
have(){ command -v "$1" >/dev/null 2>&1; }
# count lines in a file, 0 if missing
n(){ [ -f "$1" ] && wc -l < "$1" | tr -d ' ' || echo 0; }

mkdir -p "$OUT"/{gf,caido}
echo "Target: $DOMAIN    Output: $OUT/"
printf "\033[31m  AUTHORIZED TESTING ONLY — phases that touch the target are gated.\033[0m\n"

# ---- 1. SUBDOMAIN ENUMERATION (passive, no traffic to target) ---------------
c_b "1/8  Subdomain enumeration (subfinder + assetfinder)"
: > "$OUT/all.subs"
have subfinder   && subfinder -silent -d "$DOMAIN" 2>/dev/null   | anew -q "$OUT/all.subs"
have assetfinder && assetfinder --subs-only "$DOMAIN" 2>/dev/null | anew -q "$OUT/all.subs"
# always include the apex itself
echo "$DOMAIN" | anew -q "$OUT/all.subs"
c_g "found $(n "$OUT/all.subs") candidate subdomains → all.subs"

# ---- 2. DNS RESOLUTION ------------------------------------------------------
c_b "2/8  Resolving (dnsx)"
if have dnsx; then
  dnsx -silent -l "$OUT/all.subs" 2>/dev/null | anew -q "$OUT/resolved.subs"
else
  cp "$OUT/all.subs" "$OUT/resolved.subs"; c_y "dnsx not found — skipping resolve filter"
fi
c_g "$(n "$OUT/resolved.subs") resolve to an IP → resolved.subs"

# ---- 3. LIVE WEB HOSTS ------------------------------------------------------
# httpx probes which hosts actually answer HTTP(S) and grabs title/tech/status.
c_b "3/8  Probing live web hosts (httpx)   [sends traffic]"
if have httpx; then
  httpx -silent -l "$OUT/resolved.subs" \
        -title -tech-detect -status-code -json -o "$OUT/live.json" 2>/dev/null
  # plain URL list for the next phases
  if have jq; then jq -r '.url' "$OUT/live.json" 2>/dev/null | anew -q "$OUT/live.txt"
  else grep -oE 'https?://[^"]+' "$OUT/live.json" | sort -u > "$OUT/live.txt"; fi
else
  sed 's#^#https://#' "$OUT/resolved.subs" > "$OUT/live.txt"; c_y "httpx not found — assuming https://"
fi
c_g "$(n "$OUT/live.txt") live hosts → live.txt  (details: live.json)"

# ---- 4. PORT SCAN (optional) ------------------------------------------------
if [ $RUN_PORTS -eq 1 ] && have naabu; then
  c_b "4/8  Port scan (naabu, top 1000)   [sends traffic]"
  naabu -silent -l "$OUT/resolved.subs" -top-ports 1000 -o "$OUT/ports.txt" 2>/dev/null
  c_g "$(n "$OUT/ports.txt") open host:port → ports.txt"
else
  c_b "4/8  Port scan — skipped (add --ports)"
fi

# ---- 5. CRAWL + HISTORICAL URLS --------------------------------------------
# katana crawls live, gau/waybackurls pull archived URLs. Combined = the URL
# attack surface (endpoints, params, JS, old routes still reachable).
c_b "5/8  Crawl + archived URLs (katana + gau + waybackurls)   [sends traffic]"
KATANA_PROXY=()
if [ $USE_CAIDO -eq 1 ]; then
  KATANA_PROXY=(-proxy "http://$PROXY")
  c_y "routing crawl THROUGH Caido at $PROXY — watch it populate in Caido"
fi
if have katana; then
  katana -silent -list "$OUT/live.txt" -jc -d 2 -kf all "${KATANA_PROXY[@]}" 2>/dev/null \
    | anew -q "$OUT/all.urls"
fi
have gau         && gau --subs "$DOMAIN" 2>/dev/null         | anew -q "$OUT/all.urls"
have waybackurls && echo "$DOMAIN" | waybackurls 2>/dev/null | anew -q "$OUT/all.urls"
c_g "$(n "$OUT/all.urls") URLs collected → all.urls"

# ---- 6. PARAMETER TRIAGE (gf patterns) -------------------------------------
# gf buckets URLs by likely bug class from their parameters — your prioritised
# hit-list of what to test first in Caido.
c_b "6/8  Parameter triage (gf patterns)"
if have gf && [ -d "$HOME/.gf" ]; then
  for pat in xss sqli ssrf lfi redirect ssti rce idor; do
    gf "$pat" < "$OUT/all.urls" 2>/dev/null | anew -q "$OUT/gf/$pat.txt" >/dev/null
    cnt=$(n "$OUT/gf/$pat.txt"); [ "$cnt" != "0" ] && c_g "$pat: $cnt candidate URLs → gf/$pat.txt"
  done
else
  c_y "gf / ~/.gf not installed — skipping (run install.sh)"
fi

# ---- 7. NUCLEI SWEEP (optional) --------------------------------------------
if [ $RUN_NUCLEI -eq 1 ] && have nuclei; then
  c_b "7/8  Nuclei vuln sweep on live hosts   [sends traffic]"
  NUCLEI_PROXY=(); [ $USE_CAIDO -eq 1 ] && NUCLEI_PROXY=(-proxy "http://$PROXY")
  nuclei -silent -l "$OUT/live.txt" -severity low,medium,high,critical \
         "${NUCLEI_PROXY[@]}" -o "$OUT/nuclei.txt" 2>/dev/null
  c_g "$(n "$OUT/nuclei.txt") nuclei findings → nuclei.txt"
else
  c_b "7/8  Nuclei sweep — skipped (add --nuclei)"
fi

# ---- 8. CAIDO HANDOFF -------------------------------------------------------
c_b "8/8  Caido handoff"
# Scope include-list: one escaped-host regex per line. Paste into Caido → Scope
# so your passive/active workflows only fire on in-scope hosts.
awk -F/ '{print $3}' "$OUT/live.txt" | sed 's/:.*//' | sort -u \
  | sed 's/\./\\./g; s/^/^(.*\\.)?/; s/$/$/' > "$OUT/caido/scope-include.txt"
# Raw host list (handy for Caido's "Add to scope" or for other tools)
awk -F/ '{print $3}' "$OUT/live.txt" | sed 's/:.*//' | sort -u > "$OUT/caido/hosts.txt"
# A ready-to-replay URL seed list (feed via the Caido proxy or import)
cp "$OUT/all.urls" "$OUT/caido/urls-seed.txt"
c_g "scope regex  → caido/scope-include.txt  (paste into Caido → Scope → Include)"
c_g "host list    → caido/hosts.txt"
c_g "URL seed     → caido/urls-seed.txt"
if [ $USE_CAIDO -eq 1 ]; then
  c_g "crawl was proxied through Caido — check HTTP history / sitemap now."
else
  c_y "re-run with --caido to push the live crawl straight into Caido."
fi

# ---- summary ----------------------------------------------------------------
printf "\n\033[1;32m✓ Recon complete for %s\033[0m\n" "$DOMAIN"
cat <<SUM
  subdomains : $(n "$OUT/all.subs")   live hosts : $(n "$OUT/live.txt")
  URLs       : $(n "$OUT/all.urls")   xss cand.  : $(n "$OUT/gf/xss.txt")   sqli cand. : $(n "$OUT/gf/sqli.txt")
  output dir : $OUT/
  next       : open Caido → paste caido/scope-include.txt → run your passive workflows,
               then right-click the gf/* URLs → run the active probers.
SUM

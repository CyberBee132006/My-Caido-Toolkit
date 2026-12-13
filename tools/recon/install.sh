#!/usr/bin/env bash
# =============================================================================
#  install.sh — one-command installer for the My-Caido auto-recon toolchain
# -----------------------------------------------------------------------------
#  WHAT THIS DOES
#    Installs the free, open-source recon stack used by the pipeline in
#    recon.sh. This is the exact family of tools every "best free web-hacking
#    setup" guide points at (ProjectDiscovery + tomnomnom + a few extras):
#    recon finds the attack surface, then everything is proxied INTO Caido so
#    you test it in one place.
#
#  SUPPORTED OS
#    macOS (Homebrew + Go) and most Linux distros (Go). The script detects the
#    platform and uses Homebrew on macOS where a formula exists, otherwise it
#    falls back to `go install` (works everywhere Go is installed).
#
#  USAGE
#    chmod +x tools/recon/install.sh
#    ./tools/recon/install.sh            # install everything
#    ./tools/recon/install.sh --check    # only report what's missing
#
#  NOTHING here runs against a target — it only installs tools. Pointing those
#  tools at a host you are not authorized to test is on you; see the banner in
#  recon.sh.
# =============================================================================
set -uo pipefail

CHECK_ONLY=0
[ "${1:-}" = "--check" ] && CHECK_ONLY=1

# ---- pretty output helpers --------------------------------------------------
c_g(){ printf "\033[32m%s\033[0m\n" "$*"; }   # green
c_y(){ printf "\033[33m%s\033[0m\n" "$*"; }   # yellow
c_r(){ printf "\033[31m%s\033[0m\n" "$*"; }   # red
c_b(){ printf "\033[1;36m%s\033[0m\n" "$*"; } # bold cyan

have(){ command -v "$1" >/dev/null 2>&1; }

OS="$(uname -s)"
c_b "== My-Caido recon toolchain installer  (OS: $OS) =="

# ---- prerequisites ----------------------------------------------------------
# Go is the backbone: most ProjectDiscovery/tomnomnom tools are `go install`.
if ! have go; then
  c_y "Go is not installed. It is required for most tools."
  if [ "$OS" = "Darwin" ] && have brew; then
    [ $CHECK_ONLY -eq 0 ] && brew install go || c_y "  (run: brew install go)"
  else
    c_r "  Install Go first: https://go.dev/dl/  then re-run this script."
    [ $CHECK_ONLY -eq 0 ] && exit 1
  fi
fi
# Make sure the Go bin dir is on PATH so freshly-installed tools are found.
GOBIN="$(go env GOPATH 2>/dev/null)/bin"
case ":$PATH:" in *":$GOBIN:"*) :;; *) export PATH="$PATH:$GOBIN";; esac

# ---- the toolchain ----------------------------------------------------------
# Each entry: "binary|go-install-path|brew-formula(optional)|what it's for"
TOOLS=(
  "subfinder|github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest|subfinder|passive subdomain enumeration"
  "assetfinder|github.com/tomnomnom/assetfinder@latest||more subdomains (different sources)"
  "dnsx|github.com/projectdiscovery/dnsx/cmd/dnsx@latest|dnsx|fast DNS resolver / brute"
  "httpx|github.com/projectdiscovery/httpx/cmd/httpx@latest|httpx|probe which hosts are alive + tech/title/status"
  "gowitness|github.com/sensepost/gowitness@latest|gowitness|screenshot every live host (visual triage)"
  "naabu|github.com/projectdiscovery/naabu/v2/cmd/naabu@latest|naabu|fast port scan (SYN/CONNECT)"
  "katana|github.com/projectdiscovery/katana/cmd/katana@latest|katana|modern crawler (JS-aware), can proxy to Caido"
  "jsluice|github.com/BishopFox/jsluice/cmd/jsluice@latest||extract URLs, endpoints & secrets from JavaScript"
  "ffuf|github.com/ffuf/ffuf/v2@latest|ffuf|content discovery — brute-force hidden paths"
  "gau|github.com/lc/gau/v2/cmd/gau@latest|gau|pull historical URLs (Wayback/OTX/CommonCrawl)"
  "waybackurls|github.com/tomnomnom/waybackurls@latest||historical URLs from the Wayback Machine"
  "gf|github.com/tomnomnom/gf@latest||grep-for patterns (xss/sqli/ssrf/lfi candidate params)"
  "qsreplace|github.com/tomnomnom/qsreplace@latest||swap query-string values when building payloads"
  "unfurl|github.com/tomnomnom/unfurl@latest||pull domains/paths/params out of URL lists"
  "anew|github.com/tomnomnom/anew@latest||append only NEW lines (dedupe across runs)"
  "nuclei|github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest|nuclei|template-based vuln scanner"
  "interactsh-client|github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest|interactsh-client|OOB callback client for BLIND bugs"
)

missing=0
for row in "${TOOLS[@]}"; do
  IFS='|' read -r bin gopath brew desc <<<"$row"
  if have "$bin"; then
    c_g "  ✓ $bin — $desc"
    continue
  fi
  missing=$((missing+1))
  if [ $CHECK_ONLY -eq 1 ]; then
    c_y "  ✗ $bin — MISSING ($desc)"
    continue
  fi
  c_y "  → installing $bin ..."
  if [ "$OS" = "Darwin" ] && [ -n "$brew" ] && have brew; then
    brew install "$brew" >/dev/null 2>&1 && c_g "    installed via brew" && continue
  fi
  if [ -n "$gopath" ]; then
    GO111MODULE=on go install -v "$gopath" >/dev/null 2>&1 \
      && c_g "    installed via go install" \
      || c_r "    FAILED — try manually: go install $gopath"
  fi
done

# ---- gf patterns (the param-grep signatures) --------------------------------
# gf needs a pattern library; grab the community one if absent.
if have gf && [ ! -d "$HOME/.gf" ]; then
  if [ $CHECK_ONLY -eq 0 ]; then
    c_y "  → fetching gf patterns (xss, sqli, ssrf, lfi, redirect, ssti ...)"
    git clone -q https://github.com/1ndianl33t/Gf-Patterns "$HOME/.gf" 2>/dev/null \
      && c_g "    gf patterns installed to ~/.gf" \
      || c_y "    (optional) clone manually: https://github.com/1ndianl33t/Gf-Patterns -> ~/.gf"
  else
    c_y "  ✗ gf patterns (~/.gf) MISSING — optional"
  fi
fi

# ---- waymore (Python tool — archived/"deleted" URL fetcher) -----------------
if ! have waymore; then
  if [ $CHECK_ONLY -eq 1 ]; then
    c_y "  ✗ waymore — MISSING (archived/deleted URLs; pip/pipx install)"
  else
    c_y "  → installing waymore ..."
    if have pipx; then pipx install waymore >/dev/null 2>&1 && c_g "    installed via pipx"
    elif have pip3; then pip3 install --user waymore >/dev/null 2>&1 && c_g "    installed via pip3 --user"
    else c_y "    install Python's pipx/pip first, then: pipx install waymore"; fi
  fi
else
  c_g "  ✓ waymore — archived/deleted URLs"
fi

# ---- nuclei templates -------------------------------------------------------
if have nuclei && [ $CHECK_ONLY -eq 0 ]; then
  c_y "  → updating nuclei templates ..."
  nuclei -update-templates >/dev/null 2>&1 && c_g "    nuclei templates updated"
fi

echo
if [ $CHECK_ONLY -eq 1 ]; then
  [ $missing -eq 0 ] && c_g "All tools present. You're ready: ./tools/recon/recon.sh example.com" \
                     || c_y "$missing tool(s) missing — run without --check to install."
else
  c_g "Done. Make sure $GOBIN is on your PATH (add to ~/.zshrc):"
  echo "    export PATH=\"\$PATH:$GOBIN\""
  echo
  c_b "Next:  ./tools/recon/recon.sh <target-domain>   (proxy into Caido with --caido)"
fi

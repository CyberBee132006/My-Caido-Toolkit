#!/usr/bin/env bash
# =============================================================================
#  listen.sh — start an interactsh OOB listener and show your callback domain
# -----------------------------------------------------------------------------
#  Launches ProjectDiscovery's interactsh-client against the free public server,
#  prints the unique domain it gives you, and logs every DNS/HTTP/SMTP callback.
#  Copy the domain into:  python3 oob.py --domain <that-domain>
#
#  Then paste the generated payloads into your target (via Caido). When the
#  server reaches out, the hit appears HERE — proof of a blind vulnerability.
#
#  USAGE:  ./tools/oob/listen.sh
#  (install interactsh-client first:  ../recon/install.sh)
# =============================================================================
set -euo pipefail
if ! command -v interactsh-client >/dev/null 2>&1; then
  echo "interactsh-client not found. Install it:"
  echo "  go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"
  echo "  (or run ../recon/install.sh)"
  exit 1
fi
echo "Starting interactsh listener (public server). Your OOB domain prints below."
echo "Leave this running; feed the domain to: python3 tools/oob/oob.py --domain <domain>"
echo "------------------------------------------------------------------------"
# -v shows full interaction details; everything is also appended to a log file.
exec interactsh-client -v | tee "interactsh-$(date +%Y%m%d-%H%M%S).log"

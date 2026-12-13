#!/usr/bin/env bash
# =============================================================================
#  run.sh — bulk-run the My-Caido custom nuclei templates
# -----------------------------------------------------------------------------
#  Runs every template in templates/my-caido/ against a target or a host list,
#  optionally through Caido's proxy so matched requests appear in Caido too.
#
#  USAGE
#    ./templates/run.sh https://target.tld                 # single target
#    ./templates/run.sh -l recon-x/live.txt                # a host list
#    ./templates/run.sh -l live.txt --caido                # proxy into Caido
#    ./templates/run.sh https://target.tld -t exposed-files # one template
#
#  Needs nuclei (install via tools/recon/install.sh).
#  ⚠️ Sends traffic — authorized targets only.
# =============================================================================
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)/my-caido"
PROXY="127.0.0.1:8080"; USE_CAIDO=0; TARGET=""; LIST=""; ONE=""
while [ $# -gt 0 ]; do
  case "$1" in
    -l) LIST="$2"; shift ;;
    -t) ONE="$2"; shift ;;
    --caido) USE_CAIDO=1 ;;
    --proxy) PROXY="$2"; shift ;;
    http*|*.*) TARGET="$1" ;;
    *) echo "unknown arg: $1"; exit 1 ;;
  esac
  shift
done
command -v nuclei >/dev/null 2>&1 || { echo "nuclei not found — run tools/recon/install.sh"; exit 1; }

TPL="$DIR"; [ -n "$ONE" ] && TPL="$DIR/${ONE%.yaml}.yaml"
ARGS=(-t "$TPL" -stats)
[ -n "$LIST" ] && ARGS+=(-l "$LIST")
[ -n "$TARGET" ] && ARGS+=(-u "$TARGET")
[ $USE_CAIDO -eq 1 ] && ARGS+=(-proxy "http://$PROXY") && echo "routing matches through Caido at $PROXY"
[ -z "$LIST$TARGET" ] && { echo "give a target URL or -l <hostfile>"; exit 1; }

echo "Running My-Caido templates from $TPL"
nuclei "${ARGS[@]}"

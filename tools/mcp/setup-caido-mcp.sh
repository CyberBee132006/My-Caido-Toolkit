#!/usr/bin/env bash
# ============================================================================
#  setup-caido-mcp.sh  --  Install & build the community Caido MCP server, then
#                          emit ready-to-paste client configs for Claude/Cursor.
# ============================================================================
#  The Caido MCP server lets an AI assistant read/drive your running Caido
#  (traffic, Replay, findings, scope, sitemap). It is a COMMUNITY project:
#      https://github.com/c0tton-fluff/caido-mcp-server
#  It is NOT officially affiliated with Caido. Review the Go source before you
#  trust the binary — this script pauses to let you do that.
#
#  Usage:  ./tools/mcp/setup-caido-mcp.sh
#  Needs:  git, go
# ============================================================================
set -euo pipefail

REPO="https://github.com/c0tton-fluff/caido-mcp-server.git"
TAG="v1.1.0"                                   # pin to a released tag, not HEAD
CAIDO_URL="${CAIDO_URL:-http://127.0.0.1:8080}"

# Install next to the toolkit (…/My Caido /../caido-mcp-server), never inside the repo.
TOOLKIT_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEST="$(cd "$TOOLKIT_ROOT/.." && pwd)/caido-mcp-server"
GEN="$TOOLKIT_ROOT/tools/mcp/generated"

command -v git >/dev/null || { echo "ERROR: git not found."; exit 1; }
command -v go  >/dev/null || { echo "ERROR: go not found. Install Go: https://go.dev/dl/"; exit 1; }

echo "==> Cloning $REPO ($TAG) into: $DEST"
if [ -d "$DEST/.git" ]; then
  echo "    already cloned, fetching tag…"
  git -C "$DEST" fetch --depth 1 origin "refs/tags/$TAG:refs/tags/$TAG" 2>/dev/null || true
  git -C "$DEST" checkout -q "$TAG" 2>/dev/null || echo "    (couldn't checkout $TAG, using current)"
else
  git clone --depth 1 --branch "$TAG" "$REPO" "$DEST"
fi

cat <<REVIEW

  ---------------------------------------------------------------------------
  REVIEW STEP (do not skip): this is third-party code that will have access to
  your Caido project data. Skim it before building:
      less "$DEST/main.go"   # and the rest of $DEST
  ---------------------------------------------------------------------------
REVIEW
read -r -p "Reviewed and happy to build? [y/N] " ok
[ "${ok:-}" = "y" ] || { echo "Aborted. Nothing built."; exit 0; }

echo "==> Building…"
( cd "$DEST" && go build -o caido-mcp-server . )
BIN="$DEST/caido-mcp-server"
[ -x "$BIN" ] || { echo "ERROR: build did not produce $BIN"; exit 1; }
echo "    built: $BIN"

# ---- Emit ready client configs with the real absolute path -----------------
mkdir -p "$GEN"
cat > "$GEN/claude.mcp.json" <<JSON
{
  "mcpServers": {
    "caido": {
      "type": "stdio",
      "command": "$BIN",
      "args": ["serve"],
      "env": { "CAIDO_URL": "$CAIDO_URL" }
    }
  }
}
JSON
cat > "$GEN/cursor.mcp.json" <<JSON
{
  "mcpServers": {
    "caido": {
      "command": "$BIN",
      "args": ["serve"],
      "env": { "CAIDO_URL": "$CAIDO_URL" }
    }
  }
}
JSON

cat <<NEXT

==> Done. Next steps:

  1) Authorize against your running Caido (click "Allow" in the popup):
       "$BIN" login -u $CAIDO_URL

  2) Wire up your AI client:
       Claude Code  -> merge  $GEN/claude.mcp.json  into ~/.claude.json
       Cursor       -> copy   $GEN/cursor.mcp.json  into ~/.cursor/mcp.json
     then restart the client.

  3) Test:  ask it "Send a Replay request to example.com".

  Keep oversight on — approve write tools (send_request / create_finding) per call.
  Authorized targets only.
NEXT

# Caido MCP — drive Caido from an AI assistant

This connects an AI agent (Claude Code / Claude Desktop / Cursor) to **your running
Caido** so you can say things like *"filter history for requests with a `redirect`
param and send the top 5 to Replay"* and it happens — the agent reads your proxied
traffic, Replay/Automate sessions, sitemap, findings and scope, and can send Replay
requests and create findings.

It uses the **community** [`caido-mcp-server`](https://github.com/c0tton-fluff/caido-mcp-server)
(a small Go MCP server). It is **not** an official Caido project — review the Go
source before running it, as you would any third-party tool. Official tutorial:
<https://docs.caido.io/app/tutorials/mcp.html>.

## What the agent can do once connected
- Intercept / forward proxied traffic
- Filter traffic with **HTTPQL** queries
- Send requests via **Replay**; list Automate & Replay sessions
- Read full request/response data
- **Create and list findings**, create/list **scope** presets
- Discover endpoints in the **Sitemap**
- List / switch **projects**; list **workflows** and filter presets

(Full tool list: the server's README.)

## 1. Install & build the server (one time)
Needs Go. From this toolkit root:

```bash
./tools/mcp/setup-caido-mcp.sh
```

That clones `caido-mcp-server` (pinned to a released tag) next to the toolkit,
builds the binary, and prints the exact `login` + client-config lines with the
binary's absolute path already filled in. Do the review step it points you to
before you trust the binary.

## 2. Authorize it against your Caido (one time)
With Caido **running** (web UI reachable at `http://127.0.0.1:8080`):

```bash
<path-printed-by-setup>/caido-mcp-server login -u http://127.0.0.1:8080
```

Caido pops an **OAuth authorization** dialog (the `dashboard.caido.io` window) —
click **Allow**. That token is stored by the server for later `serve` runs.

## 3. Point your AI client at it
`setup-caido-mcp.sh` writes a ready snippet to `tools/mcp/generated/` with the real
path. Copy the relevant block in:

- **Claude Code / Claude CLI** → `~/.claude.json`, under `mcpServers` (see
  `generated/claude.mcp.json`).
- **Cursor** → `~/.cursor/mcp.json` (see `generated/cursor.mcp.json`).

Both run the binary as `serve` with `CAIDO_URL=http://127.0.0.1:8080`. Restart the
client, then test with: *"Send a Replay request to example.com."*

> ⚠️ Keep oversight on. Don't blanket-allowlist the write tools (`caido_send_request`,
> finding/scope creation) — approve them per call so the agent can't blast traffic
> at a target without you seeing it. **Authorized targets only.**

## Example prompts once it's wired up
- "HTTPQL: `req.method.eq:"POST" and resp.code.gte:500` — list them and summarize."
- "Pull every request to `/api/` from the sitemap and create a findings stub for each that returns 200 without auth."
- "Send request #6158 to Replay with the `id` param changed to 2 and show me the diff."
- "List my active workflows and tell me which cover SSRF."

## How this fits the rest of the toolkit
The MCP is for **conversational, live** control of Caido. The Python tools in
`tools/` (authmatrix, scorer, diff-hunter, intruder, llmtest…) are for **batch /
offline** work on exported requests and proxy traffic. They're complementary:
use the MCP to triage and pivot interactively, the CLIs to grind at scale.

# Connecting clients

The server speaks MCP over **streamable HTTP** at `/mcp`. A stdio transport is not implemented yet (see "Not yet" below), so every snippet connects to a running server: the container from `compose.yaml` on `http://127.0.0.1:4311/mcp`, or your own HTTPS URL.

Auth modes (all with the same read, write and admin tiers; see [security.md](security.md)):

- **Bearer token** (`MCP_BEARER_TOKENS_FILE`): works with every client below. Create a token with `unifi-ops token new read laptop`.
- **Cloudflare Access** (`ACCESS_*`) or a generic **OIDC** provider (`OIDC_*`): needed for clients that do OAuth, such as Claude custom connectors. The server publishes OAuth protected-resource metadata at `/.well-known/oauth-protected-resource`.

Doc status below was checked on **2026-12-07** against the pages linked. "Verified" means the snippet's shape was read from the vendor's current documentation in that session; none of them were run against a live UniFi console (no working key was available), only against this repository's mock server in tests.

- Claude Code (CLI): verified - <https://code.claude.com/docs/en/mcp>
- Claude Code plugin + marketplace: verified by `claude plugin validate` (output in [plugin-validate.txt](plugin-validate.txt)) - the CLI's own validator
- Codex CLI: verified - <https://learn.chatgpt.com/docs/extend/mcp?surface=cli> (redirect target of developers.openai.com/codex/mcp)
- Gemini CLI: verified - <https://geminicli.com/docs/tools/mcp-server/>
- VS Code / Copilot: verified (note the deprecation below) - <https://code.visualstudio.com/docs/agents/reference/mcp-configuration>
- Grok Build: verified - <https://docs.grok.com/build/agents-window/mcp>
- Cursor: partly verified: <https://cursor.com/docs/context/mcp> redirected to the Grok Build page above, which documents `.cursor/mcp.json` and `${env:NAME}`; Cursor's own page was not read - see Grok Build
- Claude.ai / Desktop custom connector: unverified in this session; the steps below are the generic ones - <https://support.claude.com> (not fetched)
- Zed, Windsurf, Goose, OpenCode: **unverified**: only the plain MCP URL and header are given - not fetched

## Claude Code

```sh
export UNIFI_MCP_TOKEN=...   # from: unifi-ops token new read me
claude mcp add --transport http unifi http://127.0.0.1:4311/mcp --header "Authorization: Bearer $UNIFI_MCP_TOKEN"
```

Or install the plugin (skills plus the same connection, reading `UNIFI_MCP_TOKEN` from the environment):

```
/plugin marketplace add nyuchi/unifi-tools
/plugin install unifi --marketplace nyuchi/unifi-tools
```

For an OAuth-protected remote server (Access or OIDC mode): `claude mcp add --transport http unifi https://mcp.example.com/mcp`, then `/mcp` and follow the browser login.

## Claude.ai and Claude Desktop (custom connector)

Needs a public HTTPS URL and Access or OIDC mode (OAuth). Settings, Connectors, add a custom connector, URL `https://mcp.example.com/mcp`. Claude finds the OAuth metadata and your identity provider signs you in. Keep writes off (`UNIFI_WRITES_ENABLED=false`) until you trust the setup.

These apps can also draw `unifi_show_panel` as a panel in the conversation (MCP Apps). Claude Code answers it in words.

## Codex CLI (`~/.codex/config.toml`)

```toml
[mcp_servers.unifi]
url = "http://127.0.0.1:4311/mcp"
bearer_token_env_var = "UNIFI_MCP_TOKEN"
```

## Gemini CLI (`~/.gemini/settings.json`)

```json
{ "mcpServers": { "unifi": { "httpUrl": "http://127.0.0.1:4311/mcp", "headers": { "Authorization": "Bearer $UNIFI_MCP_TOKEN" } } } }
```

(The page documents `$VAR` expansion for `env`; use a literal token in `headers` if expansion there does not apply on your version.)

## VS Code (`.vscode/mcp.json`)

```json
{
  "inputs": [{ "type": "promptString", "id": "unifi-token", "description": "UniFi MCP token", "password": true }],
  "servers": { "unifi": { "type": "http", "url": "http://127.0.0.1:4311/mcp", "headers": { "Authorization": "Bearer ${input:unifi-token}" } } }
}
```

The vendor page calls this the deprecated "Local harness" format and recommends a workspace-root `.mcp.json` (top-level `mcpServers`) for new Copilot configurations; the plugin's own `plugin/.mcp.json` has that shape.

## Grok Build and Cursor (`mcp.json`)

Project `.cursor/mcp.json` or `~/.cursor/mcp.json` (Grok Build reads the same):

```json
{ "mcpServers": { "unifi": { "url": "http://127.0.0.1:4311/mcp", "headers": { "Authorization": "Bearer ${env:UNIFI_MCP_TOKEN}" } } } }
```

## Zed, Windsurf, Goose, OpenCode (unverified)

Each of these takes an MCP server by URL with an `Authorization: Bearer <token>` header; their file formats were not verified here. Use the URL `http://127.0.0.1:4311/mcp` and your client's current documentation.

## Not yet

- A local stdio transport (`docker run -i ... unifi-mcp --stdio`) is **not implemented**; the server is HTTP only. The container and the compose file publish on `127.0.0.1` for local clients.
- Registry listing: `server.json` is provided for the official MCP Registry; publishing it is the owner's step (see [publish-checklist.md](publish-checklist.md)). Other directories take the same URL and description.

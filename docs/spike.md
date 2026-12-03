# Spike: stateless OAuth proxy in front of Entra (throwaway)

Goal: prove MCP clients (Claude Code CLI, claude.ai) can sign in through a proxy that
offers DCR + PKCE, delegates login to Entra, and swaps the Entra token for a Graph
token (OBO) per request, without storing anything.

## Findings

### Claude Code CLI 2.1.335 (local, http://localhost:8080) — works end to end
- Flow: `POST /mcp` → 401 → PRM → AS metadata → `POST /register` → `/authorize`
  → consent → Entra → `/oauth/callback` → `POST /token` → MCP calls → OBO → Graph.
- Registers via DCR as `Claude Code (<server name>)`, redirect `http://localhost:<random port>/callback`
  (RFC 8252 any-port loopback matching needed).
- Sends `resource=<mcp url>` (RFC 8707) on `/authorize` and `/token`; sends no `scope`.
  Proxy drops `resource` and always requests `api://<client-id>/access offline_access openid`.
- Entra v2 token (`aud`=client id, `scp`=access) validates; OBO for `Tasks.ReadWrite` succeeds
  with tenant admin consent.

### claude.ai — pending (needs https://mcp.todo.p4e.io)

## Open for the design
- Refresh-token flow not yet exercised (needs an expired access token, ~60-90 min).
- STATE_KEY must be shared across replicas; key rotation not designed.
- Consent page shown on every login; remember-consent cookie not designed.

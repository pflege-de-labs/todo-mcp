# Design: multi-user To Do MCP server in Go

Status: draft for approval · 2026-12-03

## Intent

Today `mcp-ms-todo` is a Node stdio server. Each user runs it locally, logs in by device code, and keeps an
MSAL token cache in `~/.config`. The goal is one shared, hosted server on the management cluster that every
employee of the company's Entra tenant can use from Claude Code CLI, claude.ai and other MCP clients,
signing in with their normal company login. The server is rewritten in Go, the house language.

## Goals

- Streamable HTTP MCP server at `https://mcp.todo.p4e.io/mcp`, usable from Claude Code CLI, claude.ai and
  other MCP clients that implement the MCP authorization spec (DCR + PKCE).
- Each request acts as the calling user against Microsoft Graph; no shared identity.
- Same 9 tools with the same inputs, outputs and error behaviour as the Node server (`src/index.ts`).
- Stateless: no database, any number of replicas, no sticky sessions.
- Deployed through the house pipeline (teamster/tranquila pattern) and cc-gitops.

## Non-goals

- Personal Microsoft accounts and other tenants.
- A stdio mode in the Go binary. The Node server is removed once the Go server reaches parity.
- Delete tools (none exist today).
- Revocation of issued tokens beyond what Entra offers (disable the user or revoke sessions in Entra).

## Anti-goals (failure even if it works)

- Graph or Entra refresh tokens stored server-side.
- A Graph token or the caller's token sent anywhere but Microsoft (Entra token endpoint, Graph).
- An authorization code delivered to a redirect URI outside the allowlist.
- One user's request served with another user's Graph token.

## Constraints

- Entra supports neither Dynamic Client Registration nor Client ID Metadata Documents, so the server must be
  the OAuth authorization server the clients see, in front of Entra.
- claude.ai connects from Anthropic's cloud: the server must be public. Public access goes through the
  `CloudFrontDistribution` XR (CloudFront + WAF + ACM + Route53), origin on the management cluster's external gateway.
- CloudFront origin read timeout: max 60 s per request.
- WAF `AWSManagedRulesCommonRuleSet` blocks bodies > 8 KB and long query strings; OAuth redirects carry long sealed values.
- Agent tokens cannot change `.github/workflows/`: workflow files are written, the user commits them.
- cc-gitops lives in the `pflege-de` org; changes go there as a PR.

## Approaches

| | Approach | Trade-off | Outcome |
|---|---|---|---|
| A | Clients authenticate directly against Entra with a pre-registered client ID; server validates and does OBO | Least code; works only for the Claude Code CLI (`--client-id`), not claude.ai or DCR clients | Rejected: claude.ai and other clients required |
| **B** | **Stateless OAuth proxy: server offers DCR/authorize/token, delegates login to Entra, keeps all transient state in encrypted values, hands out Entra tokens, OBO per request** | ~500 lines of security-sensitive code; no storage | **Chosen** |
| C | Full authorization server issuing own tokens, Entra refresh tokens stored encrypted in Postgres/Redis | Revocation, audit; but a database and a store of high-value secrets | Rejected: no need for revocation beyond Entra |

The spike in `spike/` (see `spike/SPIKE.md`) proved B end to end with Claude Code CLI 2.1.335 against the real
tenant: DCR, consent, Entra login, token, OBO, Graph.

## Decided by the user

- Single tenant `77e2d63e-a8eb-4c4d-96ed-a1d472cf969d`, Entra app `800799d8-ad42-4278-9c1c-9f33b2349e34`
  (Web platform, client secret, API scope `api://<client-id>/access`, v2 tokens, Graph `Tasks.ReadWrite`,
  `User.Read`, `offline_access` with admin consent).
- Public host `mcp.todo.p4e.io` via `CloudFrontDistribution` XR.
- Image on ghcr.io, built and released like teamster/tranquila; deployment in cc-gitops.
- Redirect URIs are restricted by an allowlist (no open registration).
- claude.ai verification is part of milestone 1 of this build, not of the spike.
- Rollout split: the builder seals `CLIENT_SECRET` (from the local `.env`) and a generated `STATE_KEY` with
  `kubeseal` against the management cluster's public certificate, values never printed, and commits code
  and the cc-gitops change with `agent-commit`. The user commits workflow files, merges PRs and sets
  release tags. Entra client-secret rotation stays manual; the README records expiry and renewal steps.

## Design

### Authorization server (OAuth proxy)

Endpoints, all on `BASE_URL` (`https://mcp.todo.p4e.io`):

| Endpoint | Behaviour |
|---|---|
| `GET /.well-known/oauth-protected-resource[/mcp]` | RFC 9728: `resource=<BASE_URL>/mcp`, `authorization_servers=[BASE_URL]` |
| `GET /.well-known/oauth-authorization-server` | RFC 8414: endpoints below, `code_challenge_methods_supported=[S256]`, `token_endpoint_auth_methods_supported=[none]`, `grant_types=[authorization_code, refresh_token]` |
| `POST /register` | RFC 7591. Every redirect URI must match the allowlist, else `invalid_redirect_uri`. Returns `client_id` = sealed `{name, redirect_uris}` |
| `GET /authorize` | Unseal `client_id`; `redirect_uri` must be registered (loopback: any port, RFC 8252) and still on the allowlist. Errors before this check render a page, never redirect. Requires `response_type=code`, PKCE S256. Sets browser-binding cookie, renders consent page |
| `POST /authorize` | Consent. Checks `Origin` = `BASE_URL`, browser-binding cookie matches the transaction. Redirects to Entra `authorize` with our client ID, `redirect_uri=<BASE_URL>/oauth/callback`, scope `api://<client-id>/access offline_access openid`, our own PKCE, `state` = sealed transaction |
| `GET /oauth/callback` | Unseal `state`, check browser-binding cookie again, clear it. Redirect to the client with `code` = sealed `{entra_code, entra_verifier, client_hash, redirect_uri, client_challenge}` (5 min), `state`, `iss` |
| `POST /token` | `authorization_code`: check `client_id` hash, `redirect_uri`, PKCE; redeem the Entra code with the client secret. `refresh_token`: unseal, check bound `client_id`, refresh at Entra. Returns Entra's access token and a refresh token sealed to the client (`Cache-Control: no-store`) |

- **Sealing**: AES-256-GCM with `STATE_KEY` (32 bytes, from a Secret, shared by all replicas). Each value
  carries a kind tag (`client`, `tx`, `state`, `code`, `rt`) and an expiry; a value of one kind is never
  accepted as another. Lifetimes: `client` 1 year, `tx`/`state` 10 min, `code` 5 min, `rt` 90 days.
- **Single use of codes**: the proxy redeems the Entra code only at `/token`, so Entra enforces single use.
- **Browser binding** (fixes a hole found in the spike: a consented Entra URL forwarded to a colleague would sign
  them in silently and send the code to the attacker's client): `/authorize` sets a random `__Host-todo_tx`
  cookie (`Secure; HttpOnly; SameSite=Lax; Path=/`); its SHA-256 is sealed into the transaction and checked at
  consent and callback.
- **Size**: sealed values hold no nested sealed values (store a hash of `client_id`, not the value), to keep
  the callback URL short for the WAF.
- **Ignored client parameters**: `resource` and `scope` from clients are logged and ignored; the proxy always
  requests the fixed Entra scope (Entra rejects a `resource` that does not match the scopes).
- **Allowlist** (`ALLOWED_REDIRECT_URIS`, comma-separated, exact match except loopback port):
  default loopback (`http://localhost:*`, `http://127.0.0.1:*`, any path) and
  `https://claude.ai/api/mcp/auth_callback`. Changing the list does not need a new image.
- **Consent page**: shown on every login (MCP spec requirement for proxies with a static upstream client),
  names the client and the redirect host; `X-Frame-Options: DENY`, `frame-ancestors 'none'`.
- **Key rotation**: replacing `STATE_KEY` invalidates all registrations and refresh tokens; clients re-register
  and users sign in again. Accepted for now.

### Resource server

- `/mcp` wrapped in the Go SDK's `auth.RequireBearerToken` with `Scopes: ["access"]`, `ResourceMetadataURL`
  set, small clock skew.
- Token verifier: RS256 signature via Entra JWKS (cached, auto-refresh), `iss = https://login.microsoftonline.com/<tid>/v2.0`,
  `aud = <client-id>`, `tid = <tenant>`, `exp` required, `oid` present. `TokenInfo.UserID = oid`.
- MCP transport: `StreamableHTTPHandler` with `Stateless: true`.
- OBO: exchange the caller's token at Entra (`jwt-bearer`, `requested_token_use=on_behalf_of`, scope
  `https://graph.microsoft.com/Tasks.ReadWrite`). In-memory cache per replica, keyed by SHA-256 of the
  caller's token, until the Graph token expires minus 5 min. Concurrent misses for the same key collapse into one call.
- The Graph client takes the Graph token from the request context; no process-wide token, client or account.

### Tools (parity with the Node server)

Port `src/todo.ts`, `src/resolve.ts`, `src/dates.ts`, `src/graph.ts` 1:1. Inputs, outputs (field names,
absent fields omitted), validation and messages stay as in `src/index.ts`, except:

- Messages that say "run `npm run login`" become "sign in again: reconnect the MCP server in your client".
- `todo_create_tasks` accepts at most 25 tasks per call and the 429 retry waits at most 10 s (was 30 s),
  so one call fits the CloudFront 60 s origin timeout.

Behaviour to keep, each with a Go test mirroring `test/*.test.ts`: list resolution (exact, then unique prefix,
error texts), Berlin due dates both ways (embed `time/tzdata`), Graph error mapping without leaking payloads,
one 429 retry honouring `Retry-After`, `nextLink` paging with limit, refusal to send a token to non-Graph URLs,
sequential checklist creation with partial-failure reporting, toggle by id or name.

### Service

- Layout: `cmd/todo-mcp/main.go`, packages under `internal/` (`oauth`, `graph`, `todo`, `server`).
- Config from environment: `BASE_URL`, `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET`, `STATE_KEY`,
  `ALLOWED_REDIRECT_URIS`, `ADDR` (default `:8080`), `METRICS_ADDR` (default `:9090`). Startup fails on
  missing or invalid values.
- Logging: `log/slog` JSON. Never log tokens, codes, sealed values or secrets.
- Probes: `/livez` (process up), `/readyz` (JWKS loaded).
- Metrics: OpenTelemetry SDK, Prometheus exporter on `METRICS_ADDR` (`/metrics`), ServiceMonitor in the chart.
  HTTP request count/latency per route, OAuth outcomes per endpoint and error code, OBO and Graph call
  count/latency/status, tool calls per tool and result.
- Dependencies: `modelcontextprotocol/go-sdk`, `golang-jwt/jwt/v5`, `MicahParks/keyfunc/v3`, OpenTelemetry.

### Build, release, deploy

Follow teamster/tranquila:

- `Dockerfile` (cross-compile on build platform, distroless static nonroot), `charts/todo-mcp` Helm chart
  (Deployment with 2 replicas, Service, ServiceMonitor, `extraObjects`), `.github/workflows/ci.yml`
  (shared `go-checks` with gosec on, `helm-lint`, `image-build`), `release.yml` on `v*` tags (shared
  `image-release` with cosign keyless, `secobserve-image`), `release_helm_chart.yml` (shared `helm-release`).
  Coverage gate 75 %. Renovate covers gomod, Dockerfile and actions.
- cc-gitops: `applicationsets/todo-mcp.yaml` (management cluster, namespace `todo-mcp`, labels
  `cc.p4e.io/access: external` and `cc.p4e.io/team: cc` for ghcr pull credentials), `apps/todo-mcp/values*.yaml`
  with, as `extraObjects`, a SealedSecret (`CLIENT_SECRET`, `STATE_KEY`) and the XR:
  `hostnames: [mcp.todo.p4e.io]`, `origin.domainName: todo-mcp.management.p4e.io`, `origin.mtls.enabled: true`,
  `gateway.backend: {name: todo-mcp, port: 80}`, management `clientTrafficPolicy` as in
  `apps/privatebin/resources/management/distribution.yaml`, `origin.readTimeout: 60`, `waf.mode: count` in milestone 1.
- Entra: keep `https://mcp.todo.p4e.io/oauth/callback` and `http://localhost:8080/oauth/callback` (local dev).

## Milestones

1. **Login and one tool, live.** Go server with the full OAuth proxy (hardened as above), resource server,
   OBO, `todo_list_lists`, probes, metrics; Dockerfile, chart, workflows, cc-gitops PR; deployed with WAF in count mode.
   Done when: CLI and claude.ai both sign in and list lists, a refresh after access-token expiry works, and
   the WAF count metrics are reviewed and the rule set adjusted (as privatebin did) so `waf.mode: block` passes both flows.
2. **Parity.** Remaining 8 tools and the Graph client with tests; WAF to block mode.
3. **Cut-over.** Remove the Node server and `spike/`, rewrite README (Entra setup, client setup per client), ADR for the auth proxy.

## Calls made after the builder check

- **Names**: repo `pflege-de-labs/todo-mcp`, Go module `github.com/pflege-de-labs/todo-mcp`, image
  `ghcr.io/pflege-de-labs/todo-mcp`, chart `ghcr.io/pflege-de-labs/charts/todo-mcp`.
- **Starting point**: the spike code moves into `internal/` and is hardened per this document; `spike/` is
  deleted in milestone 3.
- **Behind the proxy**: the server never derives URLs, `Secure` or the `Origin` check from `Host` or
  `X-Forwarded-*`; it compares against `BASE_URL`. The cookie is always `Secure`.
- **CloudFront forwarding**: the XR default origin request policy `AllViewerExceptHostHeader` forwards
  cookies, `Origin` and `Authorization`; caching is off. Milestone 1 starts with a smoke test through
  CloudFront: 401 challenge, metadata, register, consent POST with cookie.
- **DCR limits**: at most 5 redirect URIs of at most 512 bytes each, client name at most 100 bytes,
  request body at most 16 KB.
- **Refresh failure**: an Entra `invalid_grant` on refresh is returned to the client as `invalid_grant`,
  which makes it sign in again.
- **Tool errors**: a handler error becomes a tool result with `isError: true` and the same message text as
  the Node server; parity means same text and same result structure.
- **Human-gated steps** (the user runs them; the builder prepares and waits): claude.ai sign-in, refresh
  check after expiry, reading the WAF count metrics in CloudWatch. Further claude.ai redirect URIs (e.g. a
  `claude.com` variant) go into `ALLOWED_REDIRECT_URIS` by values change.

## Left to the builder

Package boundaries inside `internal/`, metric names, chart value names, consent page wording and style,
test structure, exact OBO cache implementation.

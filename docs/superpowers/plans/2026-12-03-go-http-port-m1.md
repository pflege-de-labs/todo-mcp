# Go HTTP MCP server — Milestone 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Go streamable-HTTP MCP server with the stateless OAuth proxy, Entra token validation, OBO and the
`todo_list_lists` tool, released through the house pipeline and live at `https://mcp.todo.p4e.io/mcp`, verified
from Claude Code CLI and claude.ai.

**Architecture:** One Go binary. `internal/oauth` is the authorization server clients see (DCR, authorize,
consent, callback, token) and delegates login to Entra, keeping transient state in AES-GCM sealed values.
`internal/resource` validates Entra v2 access tokens on `/mcp`; `internal/graph` swaps them for Graph tokens
(OBO) and calls Graph; `internal/server` registers MCP tools. `internal/app` wires everything for `cmd/todo-mcp`
and for the end-to-end test against a fake Entra and Graph.

**Tech Stack:** Go (version from `go.mod`, stable), `github.com/modelcontextprotocol/go-sdk` v1.9.x,
`github.com/golang-jwt/jwt/v5`, `github.com/MicahParks/keyfunc/v3`, `golang.org/x/sync/singleflight`,
OpenTelemetry metrics SDK + `go.opentelemetry.io/otel/exporters/prometheus`, Helm, Argo CD, Crossplane XR.

**Spec:** `docs/superpowers/specs/2026-12-03-go-http-port-design.md`. Reference implementation of the
proven flow: `the spike (git history, commit 365da58)`. Node behaviour to mirror: `src/graph.ts`, `test/graph.test.ts`.

**Scope note:** the spec puts "the Graph client" in milestone 2. This plan ports `src/graph.ts` in full here
(Task 6), because `todo_list_lists` needs paging and error mapping anyway; milestone 2 then only ports tools.

## Global Constraints

- Module `github.com/pflege-de-labs/todo-mcp`; image `ghcr.io/pflege-de-labs/todo-mcp`; chart `ghcr.io/pflege-de-labs/charts/todo-mcp`.
- Env config: `BASE_URL`, `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET`, `STATE_KEY` (32 bytes, std base64), `ALLOWED_REDIRECT_URIS` (comma-separated), `ADDR` (default `:8080`), `METRICS_ADDR` (default `:9090`). Startup fails on missing/invalid values.
- Entra scope requested by the proxy: `api://<CLIENT_ID>/access offline_access openid`. Client `resource`/`scope` are logged and ignored.
- Token checks: RS256, `iss = https://login.microsoftonline.com/<TENANT_ID>/v2.0`, `aud = <CLIENT_ID>`, `tid = <TENANT_ID>`, `exp` required, `oid` present, scope `access` (middleware `Scopes`).
- OBO scope `https://graph.microsoft.com/Tasks.ReadWrite`; cache key SHA-256 of caller token; valid until Graph token expiry minus 5 min.
- Sealed kinds and lifetimes: `client` 1 year, `tx` 10 min, `state` 10 min, `code` 5 min, `rt` 90 days. No sealed value nests another sealed value.
- Default allowlist: `http://localhost:*`, `http://127.0.0.1:*` (any port, any path), `https://claude.ai/api/mcp/auth_callback` (exact).
- DCR limits: ≤ 5 redirect URIs, each ≤ 512 bytes; `client_name` ≤ 100 bytes; body ≤ 16 KB.
- Cookie `__Host-todo_tx`: `Secure; HttpOnly; SameSite=Lax; Path=/`; always `Secure`. URLs and `Origin` check derive from `BASE_URL` only, never `Host`/`X-Forwarded-*`.
- 429 retry: once, `Retry-After` seconds, default 1 s, cap **10 s**.
- Never log tokens, codes, sealed values, secrets. Logging `log/slog` JSON to stdout.
- Probes `/livez`, `/readyz`; metrics `/metrics` on `METRICS_ADDR`.
- Coverage ≥ 75 %; gosec and govulncheck on (shared `go-checks`).
- Comments: one line max, explain why.
- Commits: Conventional Commits via `agent-commit`, ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Files under `.github/workflows/` are left uncommitted for the user.

## Review Focus

1. **Two replicas**: login starts on replica A, callback and token land on B. Expected: works, since both share `STATE_KEY`. Test: `TestEndToEndAcrossReplicas` (Task 8).
2. **Client sends `resource` and `scope`** (Claude Code does). Expected: Entra authorize and token requests contain neither. Test: `TestConsentRedirectIgnoresClientResource` (Task 4) and the fake Entra rejecting `resource` (Task 8).
3. **Code replay**: a second `/token` with the same code. Expected: `invalid_grant`, because Entra enforces single use. Test: `TestEndToEndCodeReplay` (Task 8).
4. **Callback without the browser cookie** (forwarded sign-in link). Expected: a 400 error page and no redirect to the client. Test: `TestCallbackRequiresBrowserCookie` (Task 4).
5. **Hostile `client_name`** (HTML, oversize). Expected: escaped on the consent page, and rejected over 100 bytes at registration. Tests: `TestConsentPageEscapesClientName` (Task 4), `TestRegisterLimits` (Task 3).

---

### Task 1: Module and configuration

**Files:**
- Create: `go.mod` (module `github.com/pflege-de-labs/todo-mcp`), `internal/config/config.go`, `internal/config/config_test.go`

**Interfaces:**
- Produces:
  ```go
  type Config struct {
      BaseURL, TenantID, ClientID, ClientSecret string
      StateKey         []byte
      AllowedRedirects []string
      Addr, MetricsAddr string
      EntraURL, GraphURL string // not from env; defaults https://login.microsoftonline.com, https://graph.microsoft.com/v1.0; tests override
  }
  func Load(getenv func(string) string) (Config, error)
  func (c Config) EntraEndpoint(p string) string // EntraURL + "/" + TenantID + "/oauth2/v2.0/" + p
  func (c Config) Issuer() string                // EntraURL + "/" + TenantID + "/v2.0"
  func (c Config) JWKSURL() string               // EntraURL + "/" + TenantID + "/discovery/v2.0/keys"
  func (c Config) APIScope() string              // "api://" + ClientID + "/access"
  ```

- [ ] **Step 1: Write failing tests** `TestLoadDefaults` (all required set → `Addr==":8080"`, `MetricsAddr==":9090"`, allowlist == the three defaults, `BaseURL` trailing slash trimmed), `TestLoadRejects` (table: each required var missing; `STATE_KEY` not base64; `STATE_KEY` 16 bytes; `BASE_URL` not https unless host is `localhost`; error names the variable), `TestLoadAllowlistOverride` (`ALLOWED_REDIRECT_URIS=" https://a.example/cb ,http://localhost:*"` → two trimmed entries).
- [ ] **Step 2:** `go test ./internal/config/` → FAIL (undefined `Load`).
- [ ] **Step 3:** Implement `Load` and the helpers.
- [ ] **Step 4:** `go test ./internal/config/` → PASS.
- [ ] **Step 5:** Commit `feat(config): load server configuration from env`.

### Task 2: Sealed values and redirect allowlist

**Files:**
- Create: `internal/oauth/seal.go`, `internal/oauth/seal_test.go`, `internal/oauth/redirect.go`, `internal/oauth/redirect_test.go`

**Interfaces:**
- Produces:
  ```go
  var ErrInvalid, ErrExpired error
  type Sealer struct{ /* AES-256-GCM */ }
  func NewSealer(key []byte) (*Sealer, error)
  func (s *Sealer) Seal(kind string, v any, ttl time.Duration) (string, error) // base64url(nonce|ciphertext) of {"k":kind,"v":v,"e":unix}
  func (s *Sealer) Open(kind, token string, v any) error                      // ErrInvalid for malformed/tampered/wrong kind/wrong key, ErrExpired
  type Allowlist struct{ /* parsed entries */ }
  func ParseAllowlist(entries []string) (Allowlist, error) // entry "http://localhost:*" = loopback any port any path; else exact URI
  func (a Allowlist) Allowed(uri string) bool
  func RedirectMatches(registered []string, got string) bool // exact, or loopback http with same host, path, query and any port (RFC 8252 §7.3)
  ```
  Sealer gets an injectable clock field for expiry tests (`now func() time.Time`, defaults to `time.Now`).

- [ ] **Step 1: Write failing tests**
  - `TestSealRoundTrip`: struct value survives `Seal`/`Open`.
  - `TestOpenRejects`: wrong kind, flipped byte, other key, truncated, empty → `errors.Is(err, ErrInvalid)`. Clock past ttl → `ErrExpired`.
  - `TestAllowed`: `http://localhost:49311/callback` ✓, `http://127.0.0.1:1/x` ✓, `https://claude.ai/api/mcp/auth_callback` ✓, `https://claude.ai/api/mcp/auth_callback/x` ✗, `https://evil.example/cb` ✗, `http://localhost.evil.example/cb` ✗, `http://192.168.1.1/cb` ✗, `http://localhost:1/cb#frag` ✗, `javascript:alert(1)` ✗.
  - `TestRedirectMatches`: registered `http://localhost:49311/callback` matches `http://localhost:5000/callback`, not `http://localhost:5000/other` or `http://127.0.0.1:5000/callback`; https exact only.
- [ ] **Step 2:** `go test ./internal/oauth/` → FAIL.
- [ ] **Step 3:** Implement. Start from `seal`/`unseal`/`allowedRedirect`/`redirectMatches` in `the spike (git history, commit 365da58)`.
- [ ] **Step 4:** `go test ./internal/oauth/` → PASS.
- [ ] **Step 5:** Commit `feat(oauth): sealed state and redirect allowlist`.

### Task 3: Metadata and dynamic client registration

**Files:**
- Create: `internal/oauth/server.go`, `internal/oauth/register.go`, `internal/oauth/register_test.go`, `internal/telemetry/telemetry.go`, `internal/telemetry/telemetry_test.go`

**Interfaces:**
- Consumes: `config.Config`, `Sealer`, `Allowlist`.
- Produces:
  ```go
  // internal/telemetry
  type Metrics struct{ /* OTEL instruments */ }
  func New() (*Metrics, http.Handler, error)                 // handler serves Prometheus /metrics
  func (m *Metrics) Route(route string, h http.Handler) http.Handler // request count + latency by route, method, status
  func (m *Metrics) OAuth(ctx context.Context, endpoint, outcome string) // outcome "ok" or OAuth error code
  func (m *Metrics) Upstream(ctx context.Context, target string, status int, d time.Duration) // target "entra_token", "entra_obo", "graph"
  func (m *Metrics) Tool(ctx context.Context, name string, isError bool)
  // internal/oauth
  type Server struct{ /* cfg, sealer, allowlist, http client, metrics */ }
  func NewServer(cfg config.Config, s *Sealer, a Allowlist, hc *http.Client, m *telemetry.Metrics) *Server
  func (s *Server) Register(mux *http.ServeMux) // all AS endpoints + both protected-resource metadata paths, each wrapped with m.Route
  type client struct{ Name string `json:"n"`; RedirectURIs []string `json:"r"` } // sealed as kind "client"
  ```

- [ ] **Step 1: Write failing tests**
  - `TestMetrics`: after `Route("x", h)` serves one request, `/metrics` body contains `http_server_request_duration` with `route="x"`.
  - `TestMetadata`: PRM at `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp` has `resource=BASE_URL+"/mcp"`, `authorization_servers=[BASE_URL]`. AS metadata has issuer `BASE_URL`, endpoints `/authorize`, `/token`, `/register`, `code_challenge_methods_supported=["S256"]`, `token_endpoint_auth_methods_supported=["none"]`, `grant_types_supported=["authorization_code","refresh_token"]`.
  - `TestRegister`: valid body → 201, `client_id` opens as kind `client` with the same name and URIs, `token_endpoint_auth_method=="none"`.
  - `TestRegisterLimits` (table, each → 400 `invalid_redirect_uri` or `invalid_client_metadata`): no URIs, 6 URIs, a URI of 513 bytes, `https://evil.example/cb`, a 101-byte `client_name`, a 17 KB body, invalid JSON.
- [ ] **Step 2:** `go test ./internal/...` → FAIL.
- [ ] **Step 3:** Implement. Use `auth.ProtectedResourceMetadataHandler` and `oauthex.AuthServerMeta`. Errors as `{"error","error_description"}` with `Cache-Control: no-store`. Record `m.OAuth` per outcome.
- [ ] **Step 4:** `go test ./internal/...` → PASS.
- [ ] **Step 5:** Commit `feat(oauth): metadata and dynamic client registration`.

### Task 4: Authorize, consent and callback with browser binding

**Files:**
- Create: `internal/oauth/authorize.go`, `internal/oauth/consent.html` (embedded), `internal/oauth/authorize_test.go`

**Interfaces:**
- Consumes: `Server`, `client`.
- Produces (sealed payloads, used by Task 5):
  ```go
  type authTx struct {
      ClientHash, ClientName, RedirectURI, State, Challenge string // ClientHash = base64url(SHA-256(client_id))
      CookieHash    string // base64url(SHA-256(cookie value))
      EntraVerifier string `json:",omitempty"`
  }
  type codeData struct{ Tx authTx; EntraCode string } // kind "code", 5 min
  ```

Behaviour: `GET /authorize`: unseal `client_id` (failure → 400 page). `redirect_uri` must pass `RedirectMatches` and `Allowlist.Allowed` (failure → 400 page). Then errors redirect to the client: `response_type!=code` → `unsupported_response_type`; missing challenge or method `!=S256` → `invalid_request`. On success, set cookie `__Host-todo_tx` = `rand.Text()` and render consent with hidden `tx` (kind `tx`, 10 min); `X-Frame-Options: DENY`, CSP `frame-ancestors 'none'`. `POST /authorize`: `Origin` must equal `BASE_URL` origin, the cookie must hash to `CookieHash`, then redirect to `cfg.EntraEndpoint("authorize")` with the proxy's own PKCE and `state` (kind `state`). `GET /oauth/callback`: unseal state, check the cookie, expire it (`Max-Age=-1`). An Entra `error` → redirect to the client with `access_denied`. Else redirect to the client with `code` (kind `code`), `state`, `iss=BASE_URL`.

- [ ] **Step 1: Write failing tests** (with `httptest`, a registered client, cookie jar per "browser")
  - `TestAuthorizeRejectsBeforeRedirect`: unknown `client_id`, unregistered `redirect_uri` → 400, no `Location`.
  - `TestAuthorizeErrorsRedirect`: missing PKCE → 302 to the client with `error=invalid_request` and the client `state`.
  - `TestConsentPageEscapesClientName`: client name `<script>x</script>` → body contains `&lt;script&gt;`, headers `X-Frame-Options: DENY`.
  - `TestConsentRedirectIgnoresClientResource`: authorize with `resource=…&scope=foo` → consent POST `Location` host is the Entra host. Query has `client_id=CLIENT_ID`, `redirect_uri=BASE_URL+"/oauth/callback"`, `scope="api://CLIENT_ID/access offline_access openid"`, `code_challenge_method=S256`, and no `resource`.
  - `TestConsentRequiresOriginAndCookie`: POST without cookie → 400; with `Origin: https://evil.example` → 403.
  - `TestCallbackRequiresBrowserCookie`: valid `state` from browser A, callback sent from browser B (no cookie) → 400, no `Location`.
  - `TestCallbackRedirectsWithCode`: → `Location` starts with the client redirect URI, has `state`, `iss`; `code` opens as kind `code`; total `Location` length < 2048.
- [ ] **Step 2:** `go test ./internal/oauth/` → FAIL.
- [ ] **Step 3:** Implement. Template via `html/template` + `embed`.
- [ ] **Step 4:** `go test ./internal/oauth/` → PASS.
- [ ] **Step 5:** Commit `feat(oauth): authorize, consent and callback bound to the browser`.

### Task 5: Token endpoint

**Files:**
- Create: `internal/oauth/token.go`, `internal/oauth/token_test.go`

**Interfaces:**
- Consumes: `codeData`, `authTx`.
- Produces: `type rtData struct{ ClientHash, RT string }` (kind `rt`, 90 days).

Behaviour: `authorization_code`: unseal `code`, `ClientHash` of the form's `client_id` must match, `redirect_uri` must be equal, PKCE S256 checked in constant time. Then redeem at `cfg.EntraEndpoint("token")` with `client_secret`, `code_verifier=EntraVerifier`, `redirect_uri=BASE_URL+"/oauth/callback"`, fixed scope. `refresh_token`: unseal `rt`, `ClientHash` must match, refresh at Entra with the fixed scope. Entra non-200 → 400 `invalid_grant` (description names Entra's `error` code only). Response: `access_token`, `token_type=Bearer`, `expires_in`, `scope="access"`, `refresh_token` sealed to the client. `Cache-Control: no-store`. Unknown grant → `unsupported_grant_type`. Never return `id_token`.

- [ ] **Step 1: Write failing tests** (fake Entra token endpoint via `httptest`)
  - `TestTokenAuthorizationCode`: correct verifier → 200. The fake Entra saw `client_secret`, our verifier, no `resource`. The response refresh token opens as `rt` bound to the client.
  - `TestTokenRejects` (table → 400 `invalid_grant`): wrong verifier, other `client_id`, other `redirect_uri`, expired code, `rt` presented by another client.
  - `TestTokenEntraInvalidGrant`: fake Entra 400 `invalid_grant` on refresh → client gets 400 `invalid_grant`.
  - `TestTokenUnsupportedGrant` → 400 `unsupported_grant_type`.
- [ ] **Step 2:** `go test ./internal/oauth/` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `go test ./internal/oauth/` → PASS.
- [ ] **Step 5:** Commit `feat(oauth): token endpoint redeeming at Entra`.

### Task 6: Resource server, OBO and Graph client

**Files:**
- Create: `internal/resource/verify.go`, `internal/resource/verify_test.go`, `internal/graph/obo.go`, `internal/graph/obo_test.go`, `internal/graph/client.go`, `internal/graph/client_test.go`

**Interfaces:**
- Produces:
  ```go
  // internal/resource
  func Verifier(cfg config.Config, kf jwt.Keyfunc) auth.TokenVerifier // TokenInfo{Scopes: scp split, Expiration, UserID: oid, Extra: {"raw": token}}
  func Middleware(cfg config.Config, v auth.TokenVerifier) func(http.Handler) http.Handler // RequireBearerToken, Scopes ["access"], ResourceMetadataURL BASE_URL+"/.well-known/oauth-protected-resource", ClockSkew 1m
  func RawToken(ti *auth.TokenInfo) string
  // internal/graph
  type OBO struct{ /* cache map + mutex, singleflight.Group */ }
  func NewOBO(cfg config.Config, hc *http.Client, m *telemetry.Metrics) *OBO
  func (o *OBO) Token(ctx context.Context, assertion string) (string, error)
  type Client struct{ /* base URL, token, http client, metrics */ }
  func NewClient(baseURL, token string, hc *http.Client, m *telemetry.Metrics) *Client
  func (c *Client) Do(ctx context.Context, method, path string, body, out any) error // path relative to base or absolute nextLink
  func All[T any](ctx context.Context, c *Client, path string, limit int) ([]T, error) // limit <= 0: unlimited
  type Error struct{ Status int; Message string } // Error() returns Message
  func ErrorMessage(status int, graphMsg, retryAfter string) string
  func RetryDelay(retryAfter string) time.Duration
  ```

`ErrorMessage` mirrors `graphErrorMessage` in `src/graph.ts`, with 401 text `Microsoft Graph rejected the token (401). Sign in again: reconnect the MCP server in your client.` and 403 text `Access denied (403): the app lacks consent for Tasks.ReadWrite, or your tenant requires admin consent. Sign in again or ask an admin to grant consent<detail>.` Headers on every Graph call: `Authorization`, `Content-Type: application/json`, `Prefer: outlook.timezone="Europe/Berlin"`.

- [ ] **Step 1: Write failing tests**
  - `TestVerifier` (RSA key generated in test, `jwt.Keyfunc` returning it): valid → `UserID==oid`, scopes `["access"]`. Each → `auth.ErrInvalidToken`: wrong `aud`, wrong `iss`, wrong `tid`, expired, no `exp`, no `oid`, HS256-signed, other key.
  - `TestMiddlewareChallenge`: no token → 401 with `WWW-Authenticate` containing `resource_metadata="BASE_URL/.well-known/oauth-protected-resource"`. Token without `access` scope → 403.
  - `TestOBOCachesAndCollapses`: 10 concurrent `Token` calls with the same assertion → fake Entra hit once. The form has `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `requested_token_use=on_behalf_of`, `scope=https://graph.microsoft.com/Tasks.ReadWrite`. A different assertion → second hit. A Graph token with `expires_in` 240 s is not reused (under 5 min left).
  - `TestOBOError`: fake Entra 400 `invalid_grant` → error message contains `invalid_grant` and not the assertion.
  - Port each case of `test/graph.test.ts` to `client_test.go`: `TestErrorMessage`, `TestRetryDelay` (`"3"`→3 s, `""`→1 s, `"x"`→1 s, `"120"`→**10 s**), `TestRetriesOnce429`, `TestGivesUpAfterSecond429`, `TestMapsErrorBodyWithoutPayload`, `TestAllFollowsNextLinkToLimit`, `TestRefusesNonGraphNextLink`. Inject the sleep func so tests don't wait.
- [ ] **Step 2:** `go test ./internal/...` → FAIL.
- [ ] **Step 3:** Implement. `Verifier` from `the spike (git history, commit 365da58)`, with `jwt.WithValidMethods([]string{"RS256"})`, `WithIssuer`, `WithAudience`, `WithExpirationRequired`, `WithLeeway(time.Minute)`.
- [ ] **Step 4:** `go test ./internal/...` → PASS.
- [ ] **Step 5:** Commit `feat: validate Entra tokens, OBO and Graph client`.

### Task 7: MCP server and `todo_list_lists`

**Files:**
- Create: `internal/todo/lists.go`, `internal/todo/lists_test.go`, `internal/server/server.go`, `internal/server/server_test.go`

**Interfaces:**
- Consumes: `graph.OBO`, `graph.NewClient`, `graph.All`, `resource.RawToken`, `telemetry.Metrics`.
- Produces:
  ```go
  // internal/todo
  type List struct{ ID string `json:"id"`; DisplayName string `json:"displayName"`; WellknownListName string `json:"wellknownListName,omitempty"` }
  func ListLists(ctx context.Context, c *graph.Client) ([]List, error) // All[List](ctx, c, "/me/todo/lists", 0)
  // internal/server
  func New(obo *graph.OBO, graphURL string, hc *http.Client, m *telemetry.Metrics) *mcp.Server // name "ms-todo", version from main
  ```

Tool `todo_list_lists`, description `List all Microsoft To Do task lists (id, displayName, wellknownListName).`, no input. The result is one `TextContent` holding the JSON array, as `src/index.ts` `run` does. On error: `IsError: true`, text = error message. A helper `run` wraps every handler: OBO from `req.Extra.TokenInfo`, a Graph client, the call, JSON-encode, then `m.Tool`. Milestone 2 reuses it.

- [ ] **Step 1: Write failing tests**
  - `TestListListsPages`: fake Graph with two pages → three lists, `wellknownListName` omitted when empty.
  - `TestToolListLists` (in-memory MCP client over `mcp.NewInMemoryTransports`, context carrying TokenInfo with raw token; fake OBO + Graph): text equals `[{"id":"1","displayName":"Tasks","wellknownListName":"defaultList"}]`, `IsError` false.
  - `TestToolErrorIsResult`: Graph 404 → `IsError` true, text starts with `Not found (404)`.
- [ ] **Step 2:** `go test ./internal/...` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `go test ./internal/...` → PASS.
- [ ] **Step 5:** Commit `feat: todo_list_lists tool over MCP`.

### Task 8: App wiring, binary and end-to-end test

**Files:**
- Create: `internal/app/app.go`, `internal/app/e2e_test.go`, `internal/app/fakes_test.go` (fake Entra + Graph), `cmd/todo-mcp/main.go`, `Dockerfile`, `.dockerignore`
- Modify: `.gitignore` (add `/todo-mcp`, `coverage.out`)

**Interfaces:**
- Produces:
  ```go
  // internal/app
  type App struct{ Handler, Metrics http.Handler; Ready func() bool }
  func New(ctx context.Context, cfg config.Config, hc *http.Client, version string) (*App, error)
  // cmd/todo-mcp
  var version = "dev" // set via -ldflags "-X main.version=..."
  func run(ctx context.Context, getenv func(string) string) error
  ```

`New` builds `keyfunc.NewDefaultCtx` on `cfg.JWKSURL()`, the oauth server, `/mcp` = `resource.Middleware` around `mcp.NewStreamableHTTPHandler(…, &mcp.StreamableHTTPOptions{Stateless: true})`, `/livez` (200), and `/readyz` (200 once JWKS has keys, else 503). `main` imports `_ "time/tzdata"`, serves `Handler` on `ADDR` and `Metrics` on `METRICS_ADDR`, sets `ReadHeaderTimeout` 10 s and `WriteTimeout` 65 s, and shuts down gracefully on SIGTERM. The Dockerfile mirrors teamster's (cross-compile on `$BUILDPLATFORM`, distroless static nonroot, `-X main.version=${VERSION}`, `EXPOSE 8080 9090`, entrypoint `/usr/local/bin/todo-mcp`).

Fake Entra (test-only): serves JWKS, and `/token` for `authorization_code` (single-use codes, checks PKCE and `client_secret`, rejects any `resource`), `refresh_token` and `jwt-bearer`. It issues RS256 access tokens (`aud=CLIENT_ID`, `iss`, `tid`, `oid`, `scp=access`). The test plays the browser: it follows the consent `Location`, then calls `/oauth/callback?code=<fake code>&state=<state from Location>` with the cookie jar.

- [ ] **Step 1: Write failing tests**
  - `TestEndToEnd`: unauthenticated `POST /mcp` → 401. Then register, authorize, consent, callback, token. An MCP client (`mcp.StreamableClientTransport` with bearer header) calls `todo_list_lists` → the lists. Then refresh → a new access token works.
  - `TestEndToEndAcrossReplicas`: two `App`s with the same `STATE_KEY`. Register and authorize on A; consent, callback and token on B → succeeds.
  - `TestEndToEndCodeReplay`: second `/token` with the same code → 400 `invalid_grant`.
  - `TestProbes`: `/livez` 200, `/readyz` 200 after JWKS fetched.
- [ ] **Step 2:** `go test ./...` → FAIL.
- [ ] **Step 3:** Implement `app.New`, `main`, Dockerfile.
- [ ] **Step 4:** `go test -race -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1` → PASS, total ≥ 75 %. Then `go vet ./...`, `gofmt -l .` (empty), `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` (no findings), `go run github.com/securego/gosec/v2/cmd/gosec@v2.30.0 ./...` (no findings, or each `#nosec` with a reason). `podman build -t todo-mcp:dev .` succeeds.
- [ ] **Step 5: Local smoke with the real tenant.** Stop the spike server. Run `todo-mcp` with `BASE_URL=http://localhost:8080` and the `.env` secret. In Claude Code: `claude mcp remove ms-todo-spike`, `claude mcp add --transport http ms-todo-local http://localhost:8080/mcp`. **User** signs in and lists lists. Expected: lists returned, and logs carry no token or code values.
- [ ] **Step 6:** Commit `feat: wire server, binary and container image`.

### Task 9: Helm chart

**Files:**
- Create: `charts/todo-mcp/{Chart.yaml,values.yaml,README.md,.helmignore}`, `charts/todo-mcp/templates/{_helpers.tpl,deployment.yaml,service.yaml,servicemonitor.yaml,pdb.yaml,extra-objects.yaml}`, `charts/todo-mcp/ci/default-values.yaml`

**Interfaces:**
- Produces values (consumed by Task 11):
  ```yaml
  replicaCount: 2
  image: { repository: ghcr.io/pflege-de-labs/todo-mcp, tag: "" }   # tag defaults to Chart appVersion
  config: { baseURL: "", tenantID: "", clientID: "", allowedRedirectURIs: [] }  # empty list = server default
  existingSecret: ""            # keys CLIENT_SECRET, STATE_KEY; required
  service: { port: 80 }         # targets container 8080
  metrics: { serviceMonitor: { enabled: false } }   # port 9090 named metrics
  podDisruptionBudget: { minAvailable: 1 }
  resources: {}
  extraObjects: {}              # map of name -> object or templated string, like teamster
  ```
  `Chart.yaml`: `name: todo-mcp`, `version: 0.1.0`, `appVersion: 0.1.0`. Deployment: liveness `/livez`, readiness `/readyz` on 8080. `runAsNonRoot`, `readOnlyRootFilesystem`, all capabilities dropped. Annotation `reloader.stakater.com/auto: "true"`. `required` fails rendering without `config.baseURL`, `tenantID`, `clientID` or `existingSecret`.

- [ ] **Step 1:** Write `ci/default-values.yaml` with all required values set, `serviceMonitor.enabled: true`, and one `extraObjects` entry.
- [ ] **Step 2:** `helm lint charts/todo-mcp -f charts/todo-mcp/ci/default-values.yaml` → FAIL (no chart).
- [ ] **Step 3:** Implement the chart; copy helper and extraObjects patterns from `git -C ~/src/teamster show origin/main:charts/teamster/templates/...`.
- [ ] **Step 4:** `helm lint` → `0 chart(s) failed`. `helm template t charts/todo-mcp -f charts/todo-mcp/ci/default-values.yaml` shows env `BASE_URL`, `CLIENT_SECRET` from `secretKeyRef`, both probes and the ServiceMonitor. `helm template t charts/todo-mcp` → error naming `config.baseURL`.
- [ ] **Step 5:** Commit `feat(chart): Helm chart for todo-mcp`.

### Task 10: Workflows and Renovate (user commits workflows)

**Files:**
- Modify: `.github/workflows/ci.yml` (keep the Node job until milestone 3; add jobs), `.github/renovate.json` (enable `gomod`, `dockerfile`, `helm-values`)
- Create: `.github/workflows/release.yml`, `.github/workflows/release_helm_chart.yml`

All shared workflows are pinned to `pflege-de-labs/github-workflows@2cf5d3bd6cabe68176ae9a62b29177b3aa365ca2 # v1.2.0`, mirroring tranquila:
- `ci.yml`: `checks` = `go-checks.yml` with `go-version: stable`, `coverage-threshold: 75`, gosec at its default; `chart` = `helm-lint.yml` with `chart: charts/todo-mcp`; `image` = `image-build.yml` (`needs: [checks]`, permissions `contents: read`, `packages: write`, `id-token: write`); `secobserve` as in tranquila (non-PR only).
- `release.yml`: `guard`, `verify` (`go-checks`, `coverage-threshold: 75`), `image` (`image-release.yml`, `version-check: true`), `secobserve` with `tag: ${{ github.ref_name }}`.
- `release_helm_chart.yml`: copy teamster's.

- [ ] **Step 1:** Write the files. `actionlint` if installed, else `yq . <file>` parses.
- [ ] **Step 2:** Commit only `.github/renovate.json`. **Hand the three workflow files to the user to commit** (agent tokens cannot write `.github/workflows/`).
- [ ] **Step 3:** Open the PR `feat/go-http-port` → `main` with `agent-gh pr create`; the description links the spec and this plan.
- [ ] **Step 4 (user):** review, merge, push tag `v0.1.0`. Expected: Release workflow green, image `ghcr.io/pflege-de-labs/todo-mcp:v0.1.0` signed, chart `todo-mcp` `0.1.0` published.

### Task 11: cc-gitops deployment

**Files (in `~/src/cc-gitops`, worktree `.worktrees/todo-mcp` from `origin/main`, branch `feat/todo-mcp`):**
- Create: `applicationsets/todo-mcp.yaml`, `apps/todo-mcp/values.yaml`, `apps/todo-mcp/values-management.yaml`

**Content:**
- ApplicationSet modelled on `applicationsets/teamster.yaml`: cluster selector `cc.p4e.io/provider: syseleven`, `cc.p4e.io/role: manager`; one element `chartVersion: "0.1.0"` with a renovate comment `datasource=docker depName=ghcr.io/pflege-de-labs/charts/todo-mcp`; `project: tools`; namespace `todo-mcp`; chart from `ghcr.io/pflege-de-labs/charts`; value files `apps/todo-mcp/values.yaml` + `values-{{ .nameNormalized }}.yaml`; `managedNamespaceMetadata.labels`: `cc.p4e.io/access: external`, `cc.p4e.io/team: cc`; sync options as teamster.
- `values.yaml`: `config.baseURL: https://mcp.todo.p4e.io`, `tenantID: 77e2d63e-a8eb-4c4d-96ed-a1d472cf969d`, `clientID: 800799d8-ad42-4278-9c1c-9f33b2349e34`, `existingSecret: todo-mcp-credentials`, `metrics.serviceMonitor.enabled: true`.
- `values-management.yaml` `extraObjects`:
  - `todo-mcp-credentials`: SealedSecret generated as below.
  - `todo-mcp-cloudfront`: `CloudFrontDistribution` `todo-mcp` with `hostnames: [mcp.todo.p4e.io]`, `origin: {domainName: todo-mcp.management.p4e.io, readTimeout: 60, mtls: {enabled: true}}`, `waf: {mode: count}`, `gateway.backend: {name: todo-mcp, port: 80}`, `gateway.clientTrafficPolicy` copied from `apps/privatebin/resources/management/distribution.yaml`, `tags: {Environment: management}`.
  Check the Service name the chart renders (release name `todo-mcp`) matches `gateway.backend.name`.

- [ ] **Step 1: Seal** (values never printed): from the todo-mcp checkout, run
  ```sh
  set -a; . ./.env; set +a
  kubectl create secret generic todo-mcp-credentials -n todo-mcp --dry-run=client -o yaml \
    --from-literal=CLIENT_SECRET="$CLIENT_SECRET" --from-literal=STATE_KEY="$(openssl rand -base64 32)" \
  | kubeseal --context management --format yaml > /private/tmp/…/scratchpad/sealed.yaml
  ```
  Expected: a `SealedSecret` with `encryptedData.CLIENT_SECRET` and `STATE_KEY` and no plain values. Embed it under `extraObjects`.
- [ ] **Step 2:** `helm template todo-mcp oci://ghcr.io/pflege-de-labs/charts/todo-mcp --version 0.1.0 -f apps/todo-mcp/values.yaml -f apps/todo-mcp/values-management.yaml` renders a Deployment, Service, SealedSecret and CloudFrontDistribution.
- [ ] **Step 3:** `agent-commit` `feat(todo-mcp): deploy multi-user To Do MCP server to management`; `agent-gh pr create` in `pflege-de/cc-gitops`.
- [ ] **Step 4 (user):** merge, then sync the app in Argo CD. Expected: `kubectl --context management -n todo-mcp get cloudfrontdistribution todo-mcp` → Ready (≈15 min); pods Ready.

### Task 12: Live verification (user-gated steps marked)

- [ ] **Step 1: Smoke through CloudFront:** `curl -si -X POST https://mcp.todo.p4e.io/mcp` → 401 with `WWW-Authenticate`. Both metadata URLs return JSON with `https://mcp.todo.p4e.io`. `POST /register` with a loopback URI → 201. `GET /authorize` → 200 and a `Set-Cookie: __Host-todo_tx`.
- [ ] **Step 2 (user): CLI:** `claude mcp add --transport http ms-todo https://mcp.todo.p4e.io/mcp --scope user`, authenticate, list lists.
- [ ] **Step 3 (user): claude.ai:** Settings → Connectors → add custom connector `https://mcp.todo.p4e.io/mcp`, connect, ask for lists. If it fails with `invalid_redirect_uri`, read the registered URI from the server log, add it to `config.allowedRedirectURIs` in cc-gitops, and retry.
- [ ] **Step 4 (user): Refresh:** after 90 min, ask again in both clients. Expected: log lines `grant_type=refresh_token`, tool succeeds.
- [ ] **Step 5 (user): WAF:** in CloudWatch, read the WAF metrics of the `todo-mcp` web ACL for counted rules during steps 2–4. For each counted rule, override or drop it in `waf.managedRuleGroups` (as privatebin did), in a cc-gitops PR. Record the result in `docs/` for the switch to block mode in milestone 2.
- [ ] **Step 6:** Update `docs/spike.md` "claude.ai — pending" with what claude.ai sent (client name, redirect URI, `resource`/`scope`). Commit `docs: record claude.ai findings`.

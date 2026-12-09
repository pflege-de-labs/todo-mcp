// Package app wires the OAuth proxy, resource middleware and MCP server into HTTP handlers.
package app

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/pflege-de-labs/todo-mcp/internal/config"
	"github.com/pflege-de-labs/todo-mcp/internal/ema"
	"github.com/pflege-de-labs/todo-mcp/internal/graph"
	"github.com/pflege-de-labs/todo-mcp/internal/oauth"
	"github.com/pflege-de-labs/todo-mcp/internal/resource"
	"github.com/pflege-de-labs/todo-mcp/internal/server"
	"github.com/pflege-de-labs/todo-mcp/internal/telemetry"
)

// App holds the public handler, the metrics handler (METRICS_ADDR only) and a JWKS-loaded readiness check.
type App struct {
	Handler, Metrics http.Handler
	Ready            func() bool
}

// New does not fail on an unreachable JWKS; /readyz stays 503 until keys load.
func New(ctx context.Context, cfg config.Config, hc *http.Client, version string) (*App, error) {
	m, metrics, err := telemetry.New()
	if err != nil {
		return nil, err
	}
	noErr := true // pod stays alive if Entra is briefly unreachable at start
	kf, err := keyfunc.NewDefaultOverrideCtx(ctx, []string{cfg.JWKSURL()}, keyfunc.Override{
		Client: hc, NoErrorReturnFirstHTTPReq: &noErr,
		RefreshInterval: 5 * time.Minute, // default 1h would leave readiness stuck after a failed first fetch
	})
	if err != nil {
		return nil, err
	}
	sealer, err := oauth.NewSealer(cfg.StateKey)
	if err != nil {
		return nil, err
	}
	allow, err := oauth.ParseAllowlist(cfg.AllowedRedirects)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	os := oauth.NewServer(cfg, sealer, allow, hc, m)
	verify := resource.Verifier(cfg, kf.Keyfunc)
	var app *graph.AppToken
	if cfg.EMA.Enabled {
		app = graph.NewAppToken(cfg, hc, m)
		os.EnableEMA(&ema.Service{V: ema.NewVerifier(ctx, cfg.BaseURL, cfg.EMA.Issuers, hc),
			D: ema.NewDirectory(cfg.GraphURL, app, hc, m, cfg.EMA.Domains, cfg.EMA.GroupID)})
		verify = resource.EMAVerifier(sealer, verify)
		slog.Warn("EMA enabled: Claude-issued assertions get app-only Graph access", "issuers", cfg.EMA.Issuers, "domains", cfg.EMA.Domains)
	}
	os.Register(mux)

	srv := server.New(graph.NewOBO(cfg, hc, m), app, cfg.GraphURL, hc, m, version)
	mcpH := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true})
	// Stateless mode serves only POST; method-less patterns would let junk methods into metrics labels.
	mux.Handle("POST /mcp", m.Route("mcp", resource.Middleware(cfg, verify)(deadline(55*time.Second, mcpH))))

	ready := func() bool {
		keys, err := kf.Storage().KeyReadAll(context.Background())
		return err == nil && len(keys) > 0
	}
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	return &App{Handler: mux, Metrics: metrics, Ready: ready}, nil
}

// deadline bounds the request context so a tool call ends before WriteTimeout; TimeoutHandler would break streaming.
func deadline(d time.Duration, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), d)
		defer cancel()
		h.ServeHTTP(w, r.WithContext(ctx))
	})
}

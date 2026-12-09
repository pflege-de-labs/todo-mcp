package oauth

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"github.com/pflege-de-labs/todo-mcp/internal/config"
	"github.com/pflege-de-labs/todo-mcp/internal/telemetry"
)

// Exchanger verifies a Claude-issued assertion and returns the Entra user; see internal/ema.
type Exchanger interface {
	Exchange(ctx context.Context, assertion, clientID string) (oid, sub string, err error)
}

type Server struct {
	ema       Exchanger // nil: jwt-bearer grant disabled
	cfg       config.Config
	sealer    *Sealer
	allowlist Allowlist
	hc        *http.Client
	m         *telemetry.Metrics
}

func NewServer(cfg config.Config, s *Sealer, a Allowlist, hc *http.Client, m *telemetry.Metrics) *Server {
	return &Server{cfg: cfg, sealer: s, allowlist: a, hc: hc, m: m}
}

// EnableEMA turns on the jwt-bearer grant for Claude's automatic connection.
func (s *Server) EnableEMA(x Exchanger) { s.ema = x }

func (s *Server) Register(mux *http.ServeMux) {
	prm := auth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource:             s.cfg.BaseURL + "/mcp",
		AuthorizationServers: []string{s.cfg.BaseURL},
	})
	mux.Handle("GET /.well-known/oauth-protected-resource", s.m.Route("prm", prm))
	mux.Handle("GET /.well-known/oauth-protected-resource/mcp", s.m.Route("prm", prm))
	mux.Handle("GET /.well-known/oauth-authorization-server", s.m.Route("as_metadata", http.HandlerFunc(s.asMetadata)))
	mux.Handle("GET /authorize", s.m.Route("authorize", http.HandlerFunc(s.authorize)))
	mux.Handle("POST /authorize", s.m.Route("consent", http.HandlerFunc(s.consent)))
	mux.Handle("GET /oauth/callback", s.m.Route("callback", http.HandlerFunc(s.callback)))
	mux.Handle("POST /register", s.m.Route("register", http.HandlerFunc(s.register)))
	mux.Handle("POST /token", s.m.Route("token", http.HandlerFunc(s.token)))
}

func (s *Server) asMetadata(w http.ResponseWriter, _ *http.Request) {
	b := s.cfg.BaseURL
	grants := []string{"authorization_code", "refresh_token"}
	if s.ema != nil {
		grants = append(grants, jwtBearer)
	}
	writeJSON(w, 200, oauthex.AuthServerMeta{
		Issuer:                            b,
		AuthorizationEndpoint:             b + "/authorize",
		TokenEndpoint:                     b + "/token",
		RegistrationEndpoint:              b + "/register",
		JWKSURI:                           s.cfg.JWKSURL(),
		ResponseTypesSupported:            []string{"code"},
		GrantTypesSupported:               grants,
		CodeChallengeMethodsSupported:     []string{"S256"},
		TokenEndpointAuthMethodsSupported: []string{"none"},
		ScopesSupported:                   []string{"access"},
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// failed counts and logs a rejected OAuth request; callers must not pass codes, tokens or client_ids.
func (s *Server) failed(r *http.Request, endpoint, outcome, desc string, attrs ...any) {
	s.m.OAuth(r.Context(), endpoint, outcome)
	slog.Warn("oauth failed", append([]any{"endpoint", endpoint, "outcome", outcome, "desc", desc,
		"user_agent", trunc(r.UserAgent())}, attrs...)...)
}

func oauthErr(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

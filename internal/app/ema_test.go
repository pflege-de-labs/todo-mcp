package app

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pflege-de-labs/todo-mcp/internal/config"
	"github.com/pflege-de-labs/todo-mcp/internal/oauth"
	"github.com/pflege-de-labs/todo-mcp/internal/resource"
)

func emaToken(t *testing.T, cfg config.Config, oid string) string {
	t.Helper()
	s, err := oauth.NewSealer(cfg.StateKey)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.Seal(resource.EMAKind, resource.EMAToken{OID: oid, Exp: time.Now().Add(time.Hour).Unix()}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// With the flag off, a token from the jwt-bearer grant must be worthless, even if one exists from an earlier run.
func TestEMATokenRejectedWhenDisabled(t *testing.T) {
	_, cfg := setup(t)
	a := newApp(t, cfg)
	rec := do(a.Handler, "POST", "/mcp", map[string]string{"Authorization": "Bearer " + emaToken(t, cfg, "user1"),
		"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}, nil,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`)
	if rec.Code != 401 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestEMATokenUsesAppOnlyGraphForItsUser(t *testing.T) {
	_, cfg := setup(t)
	cfg.EMA = config.EMA{Enabled: true, Issuers: []string{"https://identity.anthropic.com/issuers/x"}, Domains: []string{"example.com"},
		GroupID: "g", ClientID: emaClient, ClientSecret: emaSecret}
	srv := httptest.NewServer(newApp(t, cfg).Handler)
	defer srv.Close()
	if got := listLists(t, srv.URL, emaToken(t, cfg, "user1")); got != wantLists {
		t.Fatalf("got %s", got)
	}
}

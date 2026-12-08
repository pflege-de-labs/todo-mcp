package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/pflege-de-labs/todo-mcp/internal/config"
	"github.com/pflege-de-labs/todo-mcp/internal/graph"
	"github.com/pflege-de-labs/todo-mcp/internal/telemetry"
)

type bearer struct{ http.RoundTripper }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer x")
	return b.RoundTripper.RoundTrip(r)
}

func callTool(t *testing.T, graphH http.HandlerFunc) *mcp.CallToolResult {
	t.Helper()
	entra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"access_token":"gt","expires_in":3600}`)
	}))
	t.Cleanup(entra.Close)
	gs := httptest.NewServer(graphH)
	t.Cleanup(gs.Close)
	m, _, _ := telemetry.New()
	obo := graph.NewOBO(config.Config{TenantID: "t", ClientID: "c", ClientSecret: "s", EntraURL: entra.URL}, entra.Client(), m)
	srv := New(obo, gs.URL, gs.Client(), m, "test")
	verify := func(context.Context, string, *http.Request) (*auth.TokenInfo, error) {
		return &auth.TokenInfo{Scopes: []string{"access"}, Expiration: time.Now().Add(time.Hour), UserID: "u", Extra: map[string]any{"raw": "caller-token"}}, nil
	}
	h := auth.RequireBearerToken(verify, nil)(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true}))
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	ctx := context.Background()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: ts.URL, HTTPClient: &http.Client{Transport: bearer{http.DefaultTransport}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "todo_list_lists"})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func text(t *testing.T, r *mcp.CallToolResult) string {
	t.Helper()
	if len(r.Content) != 1 {
		t.Fatalf("content %v", r.Content)
	}
	return r.Content[0].(*mcp.TextContent).Text
}

func TestToolListLists(t *testing.T) {
	res := callTool(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gt" {
			w.WriteHeader(401)
		}
		_, _ = fmt.Fprint(w, `{"value":[{"id":"1","displayName":"Tasks","wellknownListName":"defaultList"}]}`)
	})
	if got := text(t, res); res.IsError || got != `[{"id":"1","displayName":"Tasks","wellknownListName":"defaultList"}]` {
		t.Fatalf("%v %s", res.IsError, got)
	}
}

func TestToolErrorIsResult(t *testing.T) {
	res := callTool(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		_, _ = fmt.Fprint(w, `{"error":{"message":"gone"}}`)
	})
	if got := text(t, res); !res.IsError || !strings.HasPrefix(got, "Not found (404)") {
		t.Fatalf("%v %s", res.IsError, got)
	}
}

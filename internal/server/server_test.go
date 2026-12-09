package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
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

func session(t *testing.T, graphH http.HandlerFunc) *mcp.ClientSession {
	t.Helper()
	return sessionWith(t, graphH, map[string]any{"raw": "caller-token"}, false)
}

// sessionWith serves the tools to a caller whose token carries extra; withApp enables the app-only (EMA) path.
func sessionWith(t *testing.T, graphH http.HandlerFunc, extra map[string]any, withApp bool) *mcp.ClientSession {
	t.Helper()
	entra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"access_token":"gt","expires_in":3600}`)
	}))
	t.Cleanup(entra.Close)
	gs := httptest.NewServer(graphH)
	t.Cleanup(gs.Close)
	m, _, _ := telemetry.New()
	obo := graph.NewOBO(config.Config{TenantID: "t", ClientID: "c", ClientSecret: "s", EntraURL: entra.URL}, entra.Client(), m)
	var app *graph.AppToken
	if withApp {
		app = graph.NewAppToken(config.Config{TenantID: "t", EntraURL: entra.URL}, entra.Client(), m)
	}
	srv := New(obo, app, gs.URL, gs.Client(), m, "test")
	verify := func(context.Context, string, *http.Request) (*auth.TokenInfo, error) {
		return &auth.TokenInfo{Scopes: []string{"access"}, Expiration: time.Now().Add(time.Hour), UserID: "u", Extra: extra}, nil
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
	return cs
}

func callTool(t *testing.T, graphH http.HandlerFunc) *mcp.CallToolResult {
	t.Helper()
	return callNamed(t, graphH, "todo_list_lists", nil)
}

func callNamed(t *testing.T, graphH http.HandlerFunc, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := session(t, graphH).CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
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

func TestToolsList(t *testing.T) {
	res, err := session(t, func(http.ResponseWriter, *http.Request) {}).ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Required fields per tool; listId/listName must be flattened in from the embedded ListRef.
	want := map[string][]string{
		"todo_list_lists": nil, "todo_create_list": {"displayName"}, "todo_list_tasks": nil,
		"todo_create_task": {"title"}, "todo_create_tasks": {"tasks"}, "todo_update_task": {"taskId"},
		"todo_complete_task": {"taskId"}, "todo_add_checklist_item": {"taskId", "displayName"},
		"todo_toggle_checklist_item": {"taskId"},
		"todo_delete_list":           {"listName"},
	}
	if len(res.Tools) != len(want) {
		t.Fatalf("got %d tools", len(res.Tools))
	}
	for _, tool := range res.Tools {
		req, ok := want[tool.Name]
		if !ok {
			t.Fatalf("unexpected tool %s", tool.Name)
		}
		b, _ := json.Marshal(tool.InputSchema)
		var s struct {
			Required   []string       `json:"required"`
			Properties map[string]any `json:"properties"`
		}
		_ = json.Unmarshal(b, &s)
		if !slices.Equal(s.Required, req) {
			t.Errorf("%s required %v, want %v", tool.Name, s.Required, req)
		}
		a := tool.Annotations
		switch tool.Name {
		case "todo_list_lists", "todo_list_tasks":
			if a == nil || !a.ReadOnlyHint {
				t.Errorf("%s not read-only: %+v", tool.Name, a)
			}
		case "todo_delete_list":
			if a == nil || a.DestructiveHint == nil || !*a.DestructiveHint {
				t.Errorf("%s not destructive: %+v", tool.Name, a)
			}
		case "todo_create_list", "todo_create_task", "todo_create_tasks", "todo_add_checklist_item":
			if a == nil || a.DestructiveHint == nil || *a.DestructiveHint {
				t.Errorf("%s not additive: %+v", tool.Name, a)
			}
		}
		if _, ok := s.Properties["listName"]; !slices.Contains([]string{"todo_list_lists", "todo_create_list", "todo_delete_list"}, tool.Name) && !ok {
			t.Errorf("%s lacks listName: %s", tool.Name, b)
		}
	}
}

func TestToolCreateTaskArgs(t *testing.T) {
	var body string
	res := callNamed(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			_, _ = fmt.Fprint(w, `{"value":[{"id":"L1","displayName":"Work"}]}`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		_, _ = fmt.Fprint(w, `{"id":"T1","title":"x","status":"notStarted","importance":"high"}`)
	}, "todo_create_task", map[string]any{"listName": "work", "title": "x", "importance": "high"})
	if got := text(t, res); res.IsError || got != `{"id":"T1","title":"x","status":"notStarted","importance":"high","list":"Work"}` {
		t.Fatalf("%v %s", res.IsError, got)
	}
	if body != `{"title":"x","importance":"high"}` {
		t.Fatalf("graph body %s", body)
	}
}

// An EMA token must reach Graph with the app token and only under /users/{its oid}.
func TestToolEMAUsesAppTokenForUser(t *testing.T) {
	var paths []string
	cs := sessionWith(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer gt" {
			w.WriteHeader(401)
		}
		_, _ = fmt.Fprint(w, `{"value":[]}`)
	}, map[string]any{"ema_oid": "oid-1"}, true)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "todo_list_lists"})
	if err != nil || res.IsError || len(paths) != 1 || paths[0] != "/users/oid-1/todo/lists" {
		t.Fatalf("%v %v %v", err, res, paths)
	}
}

func TestToolEMARefusedWhenDisabled(t *testing.T) {
	called := false
	cs := sessionWith(t, func(http.ResponseWriter, *http.Request) { called = true }, map[string]any{"ema_oid": "oid-1"}, false)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "todo_list_lists"})
	if err != nil || !res.IsError || called || text(t, res) != "automatic connection is disabled on this server" {
		t.Fatalf("%v %v called=%v", err, res, called)
	}
}
